// Gravenward on Azure Container Apps (DEP-1 to DEP-4), into one resource group:
//
//   az deployment group create --resource-group <group> --parameters deploy/azure/examples/public-upstream.bicepparam
//
// README.md in this folder has the steps, the parameters, the OpenTelemetry route, the costs and the TST-7 checklist;
// docs/azure-secure-defaults.md has the secure-defaults checklist (DEP-3).

targetScope = 'resourceGroup'

import { ipAllowRule } from 'modules/gateway.bicep'

// ---------------------------------------------------------------------------------------------------------------------
// Gateway

@description('Gateway image by digest, from a public registry (the template configures no registry sign-in), for example ghcr.io/mario-francis/gravenward:1.0.0@sha256:<64 lowercase hex digits>. A tag alone, a malformed digest and the all-zero placeholder digest of the examples are refused.')
param image string

@description('The policy file (section 6). Every {{upstream_url}} in it is replaced by upstreamUrl. Mounted as /etc/gravenward/policy.yaml.')
@secure()
param policyYaml string

@description('URL of the older system (DEP-4), public or on a private network the environment can reach: https:// or http://, then only the characters a URL allows (no quote, space or line break). Replaces {{upstream_url}} in policyYaml.')
@minLength(1)
param upstreamUrl string

@description('PEM of the CA that issued the older system\'s certificate, mounted as /etc/gravenward/upstream-ca.pem for the policy\'s upstream_ca_file (RTE-7). Empty: no CA file.')
@secure()
param upstreamCaPem string = ''

@description('Address ranges allowed to reach the gateway\'s ingress (CIDR). Empty: any address.')
param ipAllowList ipAllowRule[] = []

@description('vCPU of the gateway container, as a decimal string (a Consumption profile size, for example 2.0).')
param cpu string = '2.0'

@description('Memory of the gateway container, matching cpu (for example 4Gi with 2.0).')
param memory string = '4Gi'

// ---------------------------------------------------------------------------------------------------------------------
// Network

@description('Resource ID of an existing infrastructure subnet: at least a /27 (/27 or a larger range such as /26), delegated to Microsoft.App/environments, with the Microsoft.Storage and Microsoft.KeyVault service endpoints; a network security group on it must allow outbound TCP 445 (SMB) to Azure Files. The template does not check the range or the rules of a subnet you bring. Empty: a new virtual network is made.')
param infrastructureSubnetId string = ''

@description('Address space of the new virtual network. Not used with infrastructureSubnetId.')
param vnetAddressPrefix string = '10.0.0.0/24'

@description('Address range of the new infrastructure subnet, at least a /27 (a /28 or smaller is refused). Not used with infrastructureSubnetId.')
param subnetAddressPrefix string = '10.0.0.0/27'

// ---------------------------------------------------------------------------------------------------------------------
// Monitoring

@description('Resource ID of an existing Log Analytics workspace, in any resource group or subscription. Empty: a new workspace is made.')
param existingWorkspaceId string = ''

@description('Retention of a new workspace in days. Anchors must be kept as long as the audit files they check (VER-3); shorter retention leaves older audit files without anchors.')
@minValue(30)
@maxValue(730)
param logRetentionDays int = 90

@description('OTLP endpoint (gRPC, TLS) for the gateway\'s metrics, which Application Insights does not take from the managed agent. Empty: metrics are not exported. Set: otlpMetricsHeaders must not be empty.')
param otlpMetricsEndpoint string = ''

@description('Headers for otlpMetricsEndpoint, as an object of names and values, for example the endpoint\'s API key. Required (not empty) when otlpMetricsEndpoint is set.')
@secure()
param otlpMetricsHeaders { *: string } = {}

// ---------------------------------------------------------------------------------------------------------------------
// Storage and Key Vault

@description('Put a CanNotDelete lock on the audit storage account, recommended in production (README.md). Remove it before a teardown (az lock delete). Default: no lock.')
param enableStorageDeleteLock bool = false

@description('Turn on Key Vault purge protection, which cannot be turned off again: a deleted vault stays soft-deleted, its name taken, for the 90 days of retention. Default: on.')
param enableKeyVaultPurgeProtection bool = true

@description('Redundancy of the audit storage account.')
@allowed([
  'Standard_LRS'
  'Standard_ZRS'
  'Standard_GRS'
  'Standard_GZRS'
])
param storageSkuName string = 'Standard_LRS'

@description('Size limit of the audit share in GiB. Not set: the platform default.')
param auditShareQuotaGiB int?

@description('Which of the storage account\'s two keys the environment mounts the share with: 0 (key1) or 1 (key2). Switch it to rotate keys (README.md, Operations).')
@allowed([
  0
  1
])
param storageKeyIndex int = 0

// ---------------------------------------------------------------------------------------------------------------------
// Names

@description('Region of every resource.')
param location string = resourceGroup().location

@description('Base of the resource names: 3 to 10 letters and digits, starting with a letter; used in lowercase.')
@minLength(3)
@maxLength(10)
param baseName string = 'gravenward'

@description('Tags on every resource.')
param tags { *: string } = {}

@description('Makes the names that must be unique in Azure unique to this resource group.')
var suffix = uniqueString(resourceGroup().id)

@description('baseName in lowercase, as storage account names need.')
var base = toLower(baseName)

@description('Names of the resources.')
var names = {
  vnet: 'vnet-${base}'
  workspace: 'log-${base}'
  appInsights: 'appi-${base}'
  storageAccount: take('st${base}${suffix}', 24)
  share: 'audit'
  environmentStorage: 'audit'
  keyVault: 'kv-${base}-${take(suffix, 10)}'
  identity: 'id-${base}'
  environment: 'cae-${base}'
  app: 'ca-${base}'
}

// ---------------------------------------------------------------------------------------------------------------------
// Checks that stop the deployment. Each checked value below is what a module receives, so ARM always evaluates it,
// and fail() ends the deployment with the message. (Whether ARM evaluates them before it creates the first resource
// is a TST-7 check.)

@description('The parts of image around @sha256:; a pinned image has exactly two, the digest last.')
var imageParts = split(image, '@sha256:')
@description('The digest of image, the text after @sha256: (the whole image when it has none, which the checks then refuse).')
var imageDigest = last(imageParts)
@description('What is left of the digest once every lowercase hex digit is taken out: empty for a well-formed digest.')
var imageDigestRest = reduce(
  ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'],
  imageDigest,
  (rest, digit) => replace(rest, digit, '')
)
@description('The image, pinned by digest (DEP-3): one @sha256: followed by exactly 64 lowercase hex digits, not all zeros (the placeholder of the examples).')
var checkedImage = length(imageParts) != 2
  ? fail('image must name one digest (...@sha256:<64 lowercase hex digits>), not only a tag')
  : length(imageDigest) != 64 || !empty(imageDigestRest)
      ? fail('image digest must be exactly 64 lowercase hex digits after @sha256:')
      : empty(replace(imageDigest, '0', ''))
          ? fail('image digest is the all-zero placeholder of the examples; put in the digest of the image you deploy')
          : image

@description('DEP-4: the policy with the older system\'s URL in place of every {{upstream_url}}.')
var resolvedPolicy = replace(policyYaml, '{{upstream_url}}', upstreamUrl)
@description('The characters upstreamUrl may hold (RFC 3986): no quote, which would end the policy\'s single-quoted scalar, and no space, line break or other character that a URL does not allow.')
var urlAlphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!\$&()*+,;=%'
@description('The characters of urlAlphabet, one by one.')
var urlCharacters = map(range(0, length(urlAlphabet)), index => substring(urlAlphabet, index, 1))
@description('What is left of upstreamUrl once every allowed character is taken out: empty for a URL the policy can hold.')
var upstreamUrlRest = reduce(urlCharacters, upstreamUrl, (rest, character) => replace(rest, character, ''))
@description('The policy, once upstreamUrl is known to be an http or https URL with only allowed characters and no placeholder is left.')
var checkedPolicy = empty(trim(upstreamUrl))
  ? fail('upstreamUrl must not be empty')
  : !startsWith(upstreamUrl, 'https://') && !startsWith(upstreamUrl, 'http://')
      ? fail('upstreamUrl must start with https:// or http://')
      : !empty(upstreamUrlRest)
          ? fail('upstreamUrl holds a character a URL does not allow (such as a quote, a space or a line break)')
          : contains(resolvedPolicy, '{{upstream_url}}')
              ? fail('policyYaml still holds {{upstream_url}} after the substitution')
              : resolvedPolicy

@description('The CA file, if any, once it holds a certificate: anything else, such as the example placeholder, would leave the gateway unable to start.')
var checkedCaPem = empty(upstreamCaPem) || contains(upstreamCaPem, '-----BEGIN CERTIFICATE-----')
  ? upstreamCaPem
  : fail('upstreamCaPem is not a PEM certificate; replace the placeholder file')

@description('The parts of infrastructureSubnetId: /subscriptions/{s}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/{vnet}/subnets/{subnet}.')
var subnetIdParts = split(infrastructureSubnetId, '/')
@description('Whether infrastructureSubnetId has the shape of a subnet ID.')
var subnetIdShaped = length(subnetIdParts) == 11
  ? toLower('${subnetIdParts[0]}/${subnetIdParts[1]}/${subnetIdParts[3]}/${subnetIdParts[5]}/${subnetIdParts[6]}/${subnetIdParts[7]}/${subnetIdParts[9]}') == '/subscriptions/resourcegroups/providers/microsoft.network/virtualnetworks/subnets'
  : false
@description('infrastructureSubnetId, once it is empty or shaped like a subnet ID.')
var checkedSubnetId = empty(infrastructureSubnetId) || subnetIdShaped
  ? infrastructureSubnetId
  : fail('infrastructureSubnetId must be a subnet resource ID (/subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.Network/virtualNetworks/<vnet>/subnets/<subnet>)')

@description('The parts of subnetAddressPrefix around the slash: the address and the prefix length.')
var subnetPrefixParts = split(subnetAddressPrefix, '/')
@description('subnetAddressPrefix for a new subnet, once it is a CIDR range of at least a /27 (a workload profiles environment needs one). Not checked when you bring the subnet.')
var checkedSubnetPrefix = !empty(infrastructureSubnetId)
  ? subnetAddressPrefix
  : length(subnetPrefixParts) != 2
      ? fail('subnetAddressPrefix must be a CIDR range such as 10.0.0.0/27')
      : int(subnetPrefixParts[1]) > 27
          ? fail('subnetAddressPrefix must be at least a /27; a /28 or smaller is too small for the environment')
          : subnetAddressPrefix

@description('otlpMetricsEndpoint, once its headers are known not to be empty when it is set.')
var checkedOtlpMetricsEndpoint = empty(otlpMetricsEndpoint) || !empty(otlpMetricsHeaders)
  ? otlpMetricsEndpoint
  : fail('otlpMetricsHeaders must not be empty when otlpMetricsEndpoint is set')

// ---------------------------------------------------------------------------------------------------------------------
// Resources

module network 'modules/network.bicep' = {
  params: {
    location: location
    vnetName: names.vnet
    vnetAddressPrefix: vnetAddressPrefix
    subnetAddressPrefix: checkedSubnetPrefix
    infrastructureSubnetId: checkedSubnetId
    tags: tags
  }
}

module monitoring 'modules/monitoring.bicep' = {
  params: {
    location: location
    workspaceName: names.workspace
    existingWorkspaceId: existingWorkspaceId
    retentionInDays: logRetentionDays
    appInsightsName: names.appInsights
    tags: tags
  }
}

module storage 'modules/storage.bicep' = {
  params: {
    location: location
    storageAccountName: names.storageAccount
    skuName: storageSkuName
    shareName: names.share
    shareQuotaGiB: auditShareQuotaGiB
    subnetId: network.outputs.subnetId
    workspaceId: monitoring.outputs.workspaceId
    enableDeleteLock: enableStorageDeleteLock
    tags: tags
  }
}

// One user-assigned identity for the gateway, with Key Vault Secrets User on the vault.
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = {
  name: names.identity
  location: location
  tags: tags
}

module keyVault 'modules/keyvault.bicep' = {
  params: {
    location: location
    vaultName: names.keyVault
    subnetId: network.outputs.subnetId
    identityId: identity.id
    identityPrincipalId: identity.properties.principalId
    workspaceId: monitoring.outputs.workspaceId
    enablePurgeProtection: enableKeyVaultPurgeProtection
    tags: tags
  }
}

module environment 'modules/environment.bicep' = {
  params: {
    location: location
    environmentName: names.environment
    subnetId: network.outputs.subnetId
    workspaceId: monitoring.outputs.workspaceId
    // Names, not module outputs, so that what-if can predict the resources; dependsOn keeps the order.
    appInsightsName: names.appInsights
    otlpMetricsEndpoint: checkedOtlpMetricsEndpoint
    otlpMetricsHeaders: otlpMetricsHeaders
    storageAccountName: names.storageAccount
    shareName: names.share
    environmentStorageName: names.environmentStorage
    storageKeyIndex: storageKeyIndex
    tags: tags
  }
  // monitoring is already a dependency, through workspaceId.
  dependsOn: [
    storage
  ]
}

@description('DEP-3: the infrastructure subnet\'s range, from which the environment\'s ingress connects.')
var trustedProxies = network.outputs.subnetCidrs

module gateway 'modules/gateway.bicep' = {
  params: {
    location: location
    appName: names.app
    environmentId: environment.outputs.environmentId
    auditStorageName: environment.outputs.auditStorageName
    identityId: identity.id
    image: checkedImage
    policyYaml: checkedPolicy
    upstreamCaPem: checkedCaPem
    trustedProxies: empty(trustedProxies) ? fail('the infrastructure subnet has no address range') : trustedProxies
    ipAllowList: ipAllowList
    cpu: cpu
    memory: memory
    tags: tags
  }
}

@description('Host name of the gateway (HTTPS).')
output gatewayFqdn string = gateway.outputs.fqdn

@description('Resource ID of the Log Analytics workspace that holds the anchors.')
output workspaceId string = monitoring.outputs.workspaceId

@description('Name of the gateway app, for az containerapp commands (README.md, Operations).')
output gatewayAppName string = gateway.outputs.name

@description('Name of the storage account that holds the audit share.')
output auditStorageAccountName string = storage.outputs.accountName

@description('URI of the Key Vault.')
output keyVaultUri string = keyVault.outputs.vaultUri

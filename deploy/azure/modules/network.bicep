// The infrastructure subnet of the Container Apps environment (DEP-1): a new virtual network with one /27 subnet
// delegated to Microsoft.App/environments, or a subnet brought by the caller (infrastructureSubnetId). The subnet's
// address range, with loopback, is what the gateway trusts as its proxy (DEP-3, GRAVENWARD_TRUSTED_PROXIES): the
// environment's ingress runs inside it (gateway.bicep adds loopback).

@description('Region of the new virtual network.')
param location string

@description('Name of the new virtual network. Not used when infrastructureSubnetId is set.')
param vnetName string

@description('Address space of the new virtual network. Not used when infrastructureSubnetId is set.')
param vnetAddressPrefix string

@description('Address range of the new infrastructure subnet; a workload profiles environment needs at least a /27. Not used when infrastructureSubnetId is set.')
param subnetAddressPrefix string

@description('Resource ID of an existing subnet to use instead of a new network (main.bicep has checked its shape). Empty: a new network is made.')
param infrastructureSubnetId string

@description('Tags on the new virtual network.')
param tags { *: string }

@description('Whether the caller brought the subnet.')
var bringOwnSubnet = !empty(infrastructureSubnetId)

@description('Name of the new subnet.')
var subnetName = 'infrastructure'

@description('The parts of the subnet ID: /subscriptions/{s}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/{vnet}/subnets/{subnet}. Without a subnet ID they name this deployment\'s own subnet, so that no index is ever out of range, even where a resource that is not deployed still has its name worked out.')
var subnetIdParts = split(
  bringOwnSubnet
    ? infrastructureSubnetId
    : '/subscriptions/${subscription().subscriptionId}/resourceGroups/${resourceGroup().name}/providers/Microsoft.Network/virtualNetworks/${vnetName}/subnets/${subnetName}',
  '/'
)

resource vnet 'Microsoft.Network/virtualNetworks@2026-05-01' = if (!bringOwnSubnet) {
  name: vnetName
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: [
        vnetAddressPrefix
      ]
    }
    subnets: [
      {
        name: subnetName
        properties: {
          addressPrefix: subnetAddressPrefix
          delegations: [
            {
              name: 'Microsoft.App.environments'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
          // The storage account and the Key Vault allow this subnet only (DEP-3).
          serviceEndpoints: [
            {
              service: 'Microsoft.Storage'
            }
            {
              service: 'Microsoft.KeyVault'
            }
          ]
        }
      }
    ]
  }
}

resource newSubnet 'Microsoft.Network/virtualNetworks/subnets@2026-05-01' existing = if (!bringOwnSubnet) {
  parent: vnet
  name: subnetName
}

resource existingSubnet 'Microsoft.Network/virtualNetworks/subnets@2026-05-01' existing = if (bringOwnSubnet) {
  scope: resourceGroup(subnetIdParts[2], subnetIdParts[4])
  name: '${subnetIdParts[8]}/${subnetIdParts[10]}'
}

@description('Resource ID of the infrastructure subnet.')
output subnetId string = bringOwnSubnet ? existingSubnet!.id : newSubnet!.id

// A subnet has addressPrefix or, with several ranges, addressPrefixes; GRAVENWARD_TRUSTED_PROXIES takes a comma list.
@description('Address range or ranges of the infrastructure subnet, comma separated, for GRAVENWARD_TRUSTED_PROXIES.')
output subnetCidrs string = bringOwnSubnet
  ? (existingSubnet!.properties.?addressPrefix ?? join(existingSubnet!.properties.?addressPrefixes ?? [], ','))
  : subnetAddressPrefix

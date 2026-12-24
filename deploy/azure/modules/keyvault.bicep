// The Key Vault of DEP-1, for future use: v1 keeps no secrets in it (OPS-4). Azure RBAC only, the gateway's managed
// identity as Key Vault Secrets User, reachable from the infrastructure subnet only, with soft delete for 90 days.

@description('Region of the vault.')
param location string

@description('Name of the vault: 3 to 24 letters, digits and hyphens, unique in Azure.')
param vaultName string

@description('Resource ID of the infrastructure subnet, the only network allowed in.')
param subnetId string

@description('Resource ID of the gateway\'s user-assigned managed identity, for the role assignment\'s name.')
param identityId string

@description('Principal ID of the gateway\'s user-assigned managed identity.')
param identityPrincipalId string

@description('Resource ID of the Log Analytics workspace for the vault\'s audit events.')
param workspaceId string

@description('Turn on purge protection (decision pending; see README.md). It cannot be turned off again.')
param enablePurgeProtection bool

@description('Tags on every resource of this module.')
param tags { *: string }

@description('Built-in role Key Vault Secrets User.')
var secretsUserRoleId = '4633458b-17de-408a-b874-0445c86b69e6'

resource vault 'Microsoft.KeyVault/vaults@2026-05-15' = {
  name: vaultName
  location: location
  tags: tags
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    // The service accepts only true here; false is expressed by leaving the property out.
    enablePurgeProtection: enablePurgeProtection ? true : null
    enabledForDeployment: false
    enabledForDiskEncryption: false
    enabledForTemplateDeployment: false
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
      virtualNetworkRules: [
        {
          id: subnetId
          ignoreMissingVnetServiceEndpoint: false
        }
      ]
      ipRules: []
    }
  }
}

resource secretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, identityId, secretsUserRoleId)
  scope: vault
  properties: {
    principalId: identityPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', secretsUserRoleId)
  }
}

// Every data-plane operation on the vault (DEP-3).
// diagnosticSettings has no stable API version that takes a resource scope, a name of ours or categoryGroup: 2016-09-01,
// the only stable one, is the old form named 'service'. So this one resource type uses the newest preview, the only
// exception to stable API versions (README.md).
#disable-next-line use-recent-api-versions
resource vaultDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'gravenward-audit'
  scope: vault
  properties: {
    workspaceId: workspaceId
    logs: [
      {
        category: 'AuditEvent'
        enabled: true
      }
    ]
  }
}

@description('URI of the vault.')
output vaultUri string = vault.properties.vaultUri

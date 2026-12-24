// The audit folder (DEP-1): an SMB Azure Files share, reachable from the infrastructure subnet only, over SMB 3 with
// AES-GCM encryption. The environment mounts it with the account key (a documented exception of DEP-3), which this
// module never outputs; environment.bicep reads it with listKeys().

@description('Region of the storage account.')
param location string

@description('Name of the storage account: 3 to 24 lowercase letters and digits, unique in Azure.')
param storageAccountName string

@description('Redundancy of the storage account.')
param skuName string

@description('Name of the audit share.')
param shareName string

@description('Size limit of the audit share in GiB. Not set: the platform default.')
param shareQuotaGiB int?

@description('Resource ID of the infrastructure subnet, the only network allowed in.')
param subnetId string

@description('Resource ID of the Log Analytics workspace for the file service diagnostic logs.')
param workspaceId string

@description('Put a CanNotDelete lock on the storage account (decision pending; see README.md).')
param enableDeleteLock bool

@description('Tags on every resource of this module.')
param tags { *: string }

resource account 'Microsoft.Storage/storageAccounts@2026-09-01' = {
  name: storageAccountName
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: {
    name: skuName
  }
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowCrossTenantReplication: false
    isLocalUserEnabled: false
    isSftpEnabled: false
    // Documented exception (docs/azure-secure-defaults.md): Container Apps mounts the share with the account key.
    allowSharedKeyAccess: true
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
      virtualNetworkRules: [
        {
          id: subnetId
          action: 'Allow'
        }
      ]
      ipRules: []
    }
  }
}

resource fileService 'Microsoft.Storage/storageAccounts/fileServices@2026-09-01' = {
  parent: account
  name: 'default'
  properties: {
    protocolSettings: {
      smb: {
        versions: 'SMB3.0;SMB3.1.1'
        channelEncryption: 'AES-128-GCM;AES-256-GCM'
      }
    }
    // A deleted share can be restored for 14 days.
    shareDeleteRetentionPolicy: {
      enabled: true
      days: 14
    }
  }
}

resource share 'Microsoft.Storage/storageAccounts/fileServices/shares@2026-09-01' = {
  parent: fileService
  name: shareName
  properties: {
    enabledProtocols: 'SMB'
    shareQuota: shareQuotaGiB
  }
}

// Reads, writes and deletes on the share (DEP-3).
// diagnosticSettings has no stable API version that takes a resource scope, a name of ours or categoryGroup: 2016-09-01,
// the only stable one, is the old form named 'service'. So this one resource type uses the newest preview, the only
// exception to stable API versions (README.md).
#disable-next-line use-recent-api-versions
resource fileDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'gravenward-audit'
  scope: fileService
  properties: {
    workspaceId: workspaceId
    logs: [
      {
        category: 'StorageRead'
        enabled: true
      }
      {
        category: 'StorageWrite'
        enabled: true
      }
      {
        category: 'StorageDelete'
        enabled: true
      }
    ]
  }
}

resource deleteLock 'Microsoft.Authorization/locks@2020-05-01' = if (enableDeleteLock) {
  name: 'gravenward-audit-no-delete'
  scope: account
  properties: {
    level: 'CanNotDelete'
    notes: 'The account holds the gateway audit log. Remove this lock before deleting the account or its resource group.'
  }
}

@description('Name of the storage account.')
output accountName string = account.name

@description('Name of the audit share.')
output shareName string = share.name

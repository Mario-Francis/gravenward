// The Container Apps environment (DEP-1): workload profiles with the Consumption profile, in the infrastructure
// subnet, with peer traffic encryption, platform logs through Azure Monitor diagnostic settings, the managed
// OpenTelemetry agent sending logs (anchors among them, ANC-3) and traces to Application Insights, and the audit
// share registered as SMB storage with the account key (a documented exception of DEP-3).

@description('Region of the environment.')
param location string

@description('Name of the environment.')
param environmentName string

@description('Resource ID of the infrastructure subnet.')
param subnetId string

@description('Resource ID of the Log Analytics workspace for the environment\'s logs.')
param workspaceId string

@description('Name of the Application Insights resource in this resource group.')
param appInsightsName string

@description('OTLP endpoint (gRPC) that also gets the gateway\'s metrics. Empty: metrics are not exported, since Application Insights does not take them from the managed agent.')
param otlpMetricsEndpoint string

@description('Headers for otlpMetricsEndpoint, as names and values, for example an API key.')
@secure()
param otlpMetricsHeaders { *: string }

@description('Name of the storage account that holds the audit share.')
param storageAccountName string

@description('Name of the audit share.')
param shareName string

@description('Name the audit share is registered under in the environment.')
param environmentStorageName string

@description('Which of the storage account\'s two keys mounts the share: 0 (key1) or 1 (key2).')
param storageKeyIndex int

@description('Tags on every resource of this module.')
param tags { *: string }

@description('Whether metrics go to an OTLP endpoint.')
var exportMetrics = !empty(otlpMetricsEndpoint)

@description('Name of the OTLP destination for metrics.')
var metricsDestination = 'gravenward-metrics'

@description('Headers for the metrics destination, in the shape the environment takes.')
var metricsHeaders = [for header in items(otlpMetricsHeaders): {
  key: header.key
  value: header.value
}]

resource appInsights 'Microsoft.Insights/components@2020-02-02' existing = {
  name: appInsightsName
}

resource storageAccount 'Microsoft.Storage/storageAccounts@2026-09-01' existing = {
  name: storageAccountName
}

resource environment 'Microsoft.App/managedEnvironments@2026-07-01' = {
  name: environmentName
  location: location
  tags: tags
  properties: {
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
    vnetConfiguration: {
      infrastructureSubnetId: subnetId
      // The gateway's ingress is public (external); the older system may still be on a private network (DEP-4).
      internal: false
    }
    peerTrafficConfiguration: {
      encryption: {
        enabled: true
      }
    }
    // Console and system logs go through the diagnostic setting below (ContainerAppConsoleLogs and
    // ContainerAppSystemLogs), not through a workspace key.
    appLogsConfiguration: {
      destination: 'azure-monitor'
    }
    // The managed OpenTelemetry agent (preview, see README.md). It sets OTEL_EXPORTER_OTLP_ENDPOINT and
    // OTEL_EXPORTER_OTLP_PROTOCOL (grpc) in the gateway's container, so the gateway exports with no setting of its own.
    appInsightsConfiguration: {
      connectionString: appInsights.properties.ConnectionString
    }
    openTelemetryConfiguration: {
      destinationsConfiguration: exportMetrics
        ? {
            otlpConfigurations: [
              {
                name: metricsDestination
                endpoint: otlpMetricsEndpoint
                insecure: false
                headers: metricsHeaders
              }
            ]
          }
        : null
      logsConfiguration: {
        destinations: [
          'appInsights'
        ]
      }
      tracesConfiguration: {
        destinations: [
          'appInsights'
        ]
      }
      metricsConfiguration: exportMetrics
        ? {
            destinations: [
              metricsDestination
            ]
          }
        : null
    }
  }
}

// diagnosticSettings has no stable API version that takes a resource scope, a name of ours or categoryGroup: 2016-09-01,
// the only stable one, is the old form named 'service'. So this one resource type uses the newest preview, the only
// exception to stable API versions (README.md).
#disable-next-line use-recent-api-versions
resource environmentDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'gravenward-logs'
  scope: environment
  properties: {
    workspaceId: workspaceId
    logs: [
      {
        categoryGroup: 'allLogs'
        enabled: true
      }
    ]
  }
}

// SMB, read and write. The key goes straight from listKeys() into the environment and is never a parameter or an
// output. To rotate keys, run deploy/azure/update.sh with the other storageKeyIndex, which starts a new replica that
// mounts the share with that key, then renew the old key (README.md, "Rotating the storage account key").
resource auditStorage 'Microsoft.App/managedEnvironments/storages@2026-07-01' = {
  parent: environment
  name: environmentStorageName
  properties: {
    azureFile: {
      accountName: storageAccount.name
      accountKey: storageAccount.listKeys().keys[storageKeyIndex].value
      shareName: shareName
      accessMode: 'ReadWrite'
    }
  }
}

@description('Resource ID of the environment.')
output environmentId string = environment.id

@description('Name the audit share is registered under in the environment.')
output auditStorageName string = auditStorage.name

// The monitoring system that keeps the anchors (ANC-3, DEP-1): a Log Analytics workspace, new or existing, and a
// workspace-based Application Insights resource, which the environment's managed OpenTelemetry agent sends logs
// (anchors among them) and traces to. Anchors are only worth as much as this system's separate access control
// (ANC-7), so the workspace takes Microsoft Entra sign-ins only (disableLocalAuth).

@description('Region of the new resources.')
param location string

@description('Name of the new Log Analytics workspace. Not used when existingWorkspaceId is set.')
param workspaceName string

@description('Resource ID of an existing Log Analytics workspace, in any resource group or subscription. Empty: a new workspace is made.')
param existingWorkspaceId string

@description('Retention of the new workspace, in days. Anchors must be kept as long as the audit files they check (VER-3).')
param retentionInDays int

@description('Name of the Application Insights resource.')
param appInsightsName string

@description('Tags on every resource of this module.')
param tags { *: string }

@description('Whether this template makes the workspace.')
var newWorkspace = empty(existingWorkspaceId)

resource workspace 'Microsoft.OperationalInsights/workspaces@2026-03-01' = if (newWorkspace) {
  name: workspaceName
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: retentionInDays
    features: {
      // Queries and ingestion with Microsoft Entra ID only, no workspace keys (DEP-3).
      disableLocalAuth: true
      enableLogAccessUsingOnlyResourcePermissions: true
    }
  }
}

@description('Resource ID of the workspace, new or existing.')
var workspaceId = newWorkspace ? workspace.id : existingWorkspaceId

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: appInsightsName
  location: location
  tags: tags
  kind: 'other'
  properties: {
    Application_Type: 'other'
    WorkspaceResourceId: workspaceId
    IngestionMode: 'LogAnalytics'
    // Every anchor must arrive (ANC-3); sampling would drop some.
    SamplingPercentage: 100
    // Documented exception (docs/azure-secure-defaults.md): the managed OpenTelemetry agent sends with the
    // connection string, which local authentication must accept.
    DisableLocalAuth: false
  }
}

// Who read or queried the workspace (DEP-3). Only on a workspace this template made.
// diagnosticSettings has no stable API version that takes a resource scope, a name of ours or categoryGroup: 2016-09-01,
// the only stable one, is the old form named 'service'. So this one resource type uses the newest preview, the only
// exception to stable API versions (README.md).
#disable-next-line use-recent-api-versions
resource workspaceDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (newWorkspace) {
  name: 'gravenward-audit'
  scope: workspace
  properties: {
    workspaceId: workspace.id
    logs: [
      {
        category: 'Audit'
        enabled: true
      }
    ]
  }
}

@description('Resource ID of the Log Analytics workspace, new or existing.')
output workspaceId string = workspaceId

@description('Name of the Application Insights resource.')
output appInsightsName string = appInsights.name

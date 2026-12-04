targetScope = 'resourceGroup'

param location string = resourceGroup().location
param owner string
@minLength(4)
@maxLength(63)
param workspaceName string
param appName string
param environmentName string
@description('Operational logs only; signing audit retention in storage is unchanged.')
@minValue(30)
@maxValue(730)
param retentionDays int = 30

resource app 'Microsoft.Web/sites@2023-12-01' existing = { name: appName }
resource environment 'Microsoft.App/managedEnvironments@2025-01-01' existing = { name: environmentName }
resource workspace 'Microsoft.OperationalInsights/workspaces@2026-03-01' = {
  name: workspaceName
  location: location
  tags: { CodeSigningOwner: owner, Workload: 'CodeSigning-Operations' }
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: retentionDays
    features: {
      disableLocalAuth: true
      enableLogAccessUsingOnlyResourcePermissions: true
    }
    publicNetworkAccessForIngestion: 'Enabled'
    publicNetworkAccessForQuery: 'Enabled'
  }
}
// Deliberately exclude HTTP/authentication logs: URLs can contain authentication or download tokens.
resource webLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'codesigning-operations'
  scope: app
  properties: {
    workspaceId: workspace.id
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      { category: 'AppServiceConsoleLogs', enabled: true }
      { category: 'AppServicePlatformLogs', enabled: true }
    ]
  }
}
resource workerLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'codesigning-operations'
  scope: environment
  properties: {
    workspaceId: workspace.id
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      { category: 'ContainerAppConsoleLogs', enabled: true }
      { category: 'ContainerAppSystemLogs', enabled: true }
    ]
  }
}

output workspaceId string = workspace.id
output workspaceCustomerId string = workspace.properties.customerId

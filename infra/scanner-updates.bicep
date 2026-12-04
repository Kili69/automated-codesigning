targetScope = 'resourceGroup'

param appName string
param registryName string
param analysisJobName string
@description('Separately approved permission for fresh scanner-health executions when Analysis uses Event/minimum zero. Never grants start on Signer.')
param enableEventVerification bool = false

resource app 'Microsoft.Web/sites@2023-12-01' existing = { name: appName }
resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = { name: registryName }
resource job 'Microsoft.App/jobs@2025-01-01' existing = { name: analysisJobName }

resource buildRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, app.id, registry.id, 'scanner-build')
  properties: {
    roleName: 'CodeSigning scanner builds ${uniqueString(app.id, registry.id)}'
    description: 'Build scanner-only immutable images in the installation registry.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: [
        'Microsoft.ContainerRegistry/registries/read'
        'Microsoft.ContainerRegistry/registries/scheduleRun/action'
        'Microsoft.ContainerRegistry/registries/listBuildSourceUploadUrl/action'
        'Microsoft.ContainerRegistry/registries/runs/read'
        'Microsoft.Authorization/permissions/read'
      ]
      notActions: []
      dataActions: []
      notDataActions: []
    }]
  }
}
resource workerRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, app.id, job.id, 'scanner-rollout')
  properties: {
    roleName: 'CodeSigning scanner rollout ${uniqueString(app.id, job.id)}'
    description: 'Activate and verify scanner images on the single installation analysis job.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: concat([
        'Microsoft.App/jobs/read'
        'Microsoft.App/jobs/write'
        'Microsoft.App/jobs/executions/read'
        'Microsoft.Authorization/permissions/read'
      ], enableEventVerification ? ['Microsoft.App/jobs/start/action'] : [])
      notActions: []
      dataActions: []
      notDataActions: []
    }]
  }
}
resource buildAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(registry.id, app.id, buildRole.id)
  scope: registry
  properties: {
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: buildRole.id
  }
}
resource workerAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(job.id, app.id, workerRole.id)
  scope: job
  properties: {
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: workerRole.id
  }
}

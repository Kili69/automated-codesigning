targetScope = 'resourceGroup'

// Coordination resources/rights only: callers must separately coordinate compatible
// code, producer flags, job trigger changes and continuously available Web recovery.
param storageName string
param appName string
param analysisIdentityName string
param signingIdentityName string

var blobContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var queueSender = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a')
var queueContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '974c5e8b-45b9-4653-ba55-5f855dd0fb88')
resource storage 'Microsoft.Storage/storageAccounts@2025-01-01' existing = { name: storageName }
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' existing = { parent: storage, name: 'default' }
resource queues 'Microsoft.Storage/storageAccounts/queueServices@2025-01-01' existing = { parent: storage, name: 'default' }
resource app 'Microsoft.Web/sites@2023-12-01' existing = { name: appName }
resource analysis 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = { name: analysisIdentityName }
resource signing 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = { name: signingIdentityName }
resource analysisQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2025-01-01' existing = { parent: queues, name: 'code-analysis' }
resource signingQueues 'Microsoft.Storage/storageAccounts/queueServices/queues@2025-01-01' = [
  for name in ['code-signing', 'code-signing-poison']: { parent: queues, name: name }
]
resource outbox 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = {
  parent: blobs
  name: 'worker-events'
  properties: { publicAccess: 'None' }
}
var producerIds = [app.id, analysis.id, signing.id]
var producerPrincipals = [app.identity.principalId, analysis.properties.principalId, signing.properties.principalId]
resource outboxRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (id, i) in producerIds: {
    name: guid(outbox.id, id, blobContributor)
    scope: outbox
    properties: { principalId: producerPrincipals[i], principalType: 'ServicePrincipal', roleDefinitionId: blobContributor }
  }
]
resource webAnalysisSender 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(analysisQueue.id, app.id, queueSender)
  scope: analysisQueue
  properties: { principalId: app.identity.principalId, principalType: 'ServicePrincipal', roleDefinitionId: queueSender }
}
resource signingSenders 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (id, i) in take(producerIds, 2): {
    name: guid(signingQueues[0].id, id, queueSender)
    scope: signingQueues[0]
    properties: { principalId: producerPrincipals[i], principalType: 'ServicePrincipal', roleDefinitionId: queueSender }
  }
]
resource signingConsumers 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (name, i) in ['code-signing', 'code-signing-poison']: {
    name: guid(signingQueues[i].id, signing.id, queueContributor)
    scope: signingQueues[i]
    properties: { principalId: signing.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: queueContributor }
  }
]

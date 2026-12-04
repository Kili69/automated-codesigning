targetScope = 'resourceGroup'

@description('Explicitly approved bootstrap only. Web will be able to change both worker templates, including the privileged Signer template. Never deploy automatically during an application update.')
param appName string
param storageName string
param analysisJobName string
param signingJobName string
param analysisIdentityName string
param signingIdentityName string

resource app 'Microsoft.Web/sites@2023-12-01' existing = { name: appName }
resource storage 'Microsoft.Storage/storageAccounts@2025-01-01' existing = { name: storageName }
resource analysis 'Microsoft.App/jobs@2025-01-01' existing = { name: analysisJobName }
resource signing 'Microsoft.App/jobs@2025-01-01' existing = { name: signingJobName }
resource analysisIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = { name: analysisIdentityName }
resource signingIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = { name: signingIdentityName }

var blobRole = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
var senderRole = 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a'
var consumerRole = '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
var condition = join([
  '(!(ActionMatches{\'Microsoft.Authorization/roleAssignments/write\'})) OR ('
  '(@Request[Microsoft.Authorization/roleAssignments:PrincipalType] ForAnyOfAnyValues:StringEqualsIgnoreCase {\'ServicePrincipal\'}) AND ('
  '(@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${blobRole}} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {${app.identity.principalId}, ${analysisIdentity.properties.principalId}, ${signingIdentity.properties.principalId}})'
  'OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${senderRole}} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {${app.identity.principalId}, ${analysisIdentity.properties.principalId}})'
  'OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${consumerRole}} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {${signingIdentity.properties.principalId}})'
  '))'
], ' ')

resource discoveryRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, app.id, 'worker-discovery')
  properties: {
    roleName: 'CodeSigning worker discovery ${uniqueString(app.id)}'
    description: 'Read installation ownership and identities; no secrets or resource changes.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{ actions: [
      'Microsoft.Resources/subscriptions/resourceGroups/read'
      'Microsoft.ManagedIdentity/userAssignedIdentities/read'
      'Microsoft.Authorization/permissions/read'
    ], notActions: [], dataActions: [], notDataActions: [] }]
  }
}
resource webRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, app.id, 'worker-web-read')
  properties: {
    roleName: 'CodeSigning worker web inspection ${uniqueString(app.id)}'
    description: 'Inspect the existing web identity and Always On setting; cannot change or restart Web.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{ actions: ['Microsoft.Web/sites/read', 'Microsoft.Web/sites/config/read'], notActions: [], dataActions: [], notDataActions: [] }]
  }
}
resource jobRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, app.id, 'worker-settings')
  properties: {
    roleName: 'CodeSigning worker settings ${uniqueString(app.id)}'
    description: 'Change the two worker templates/triggers and inspect executions. Template write can use worker identities. No explicit start, stop, delete or secret-list action.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{ actions: [
      'Microsoft.App/jobs/read'
      'Microsoft.App/jobs/write'
      'Microsoft.App/jobs/executions/read'
    ], notActions: [], dataActions: [], notDataActions: [] }]
  }
}
resource storageRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, app.id, storage.id, 'worker-resources')
  properties: {
    roleName: 'CodeSigning worker resources ${uniqueString(app.id, storage.id)}'
    description: 'Create/read queue and container resources inside this installation storage account. No storage keys, deletion or data access.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{ actions: [
      'Microsoft.Storage/storageAccounts/read'
      'Microsoft.Storage/storageAccounts/blobServices/containers/read'
      'Microsoft.Storage/storageAccounts/blobServices/containers/write'
      'Microsoft.Storage/storageAccounts/queueServices/queues/read'
      'Microsoft.Storage/storageAccounts/queueServices/queues/write'
    ], notActions: [], dataActions: [], notDataActions: [] }]
  }
}
resource delegationRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, app.id, storage.id, 'worker-data-grants')
  properties: {
    roleName: 'CodeSigning worker data grants ${uniqueString(app.id, storage.id)}'
    description: 'Role assignment read/write, constrained by the assignment condition to three data roles and the existing installation identities. No role deletion/definition writes.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{ actions: [
      'Microsoft.Authorization/roleAssignments/read'
      'Microsoft.Authorization/roleAssignments/write'
    ], notActions: [], dataActions: [], notDataActions: [] }]
  }
}
resource discoveryAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, app.id, discoveryRole.id)
  properties: { principalId: app.identity.principalId, principalType: 'ServicePrincipal', roleDefinitionId: discoveryRole.id }
}
resource webAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(app.id, webRole.id)
  scope: app
  properties: { principalId: app.identity.principalId, principalType: 'ServicePrincipal', roleDefinitionId: webRole.id }
}
resource analysisAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(analysis.id, app.id, jobRole.id)
  scope: analysis
  properties: { principalId: app.identity.principalId, principalType: 'ServicePrincipal', roleDefinitionId: jobRole.id }
}
resource signingAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(signing.id, app.id, jobRole.id)
  scope: signing
  properties: { principalId: app.identity.principalId, principalType: 'ServicePrincipal', roleDefinitionId: jobRole.id }
}
resource storageAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, app.id, storageRole.id)
  scope: storage
  properties: { principalId: app.identity.principalId, principalType: 'ServicePrincipal', roleDefinitionId: storageRole.id }
}
resource delegationAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, app.id, delegationRole.id)
  scope: storage
  properties: {
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: delegationRole.id
    conditionVersion: '2.0'
    condition: condition
  }
}

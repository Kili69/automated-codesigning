param foundryName string
param appIdentityPrincipalId string

resource foundry 'Microsoft.CognitiveServices/accounts@2024-10-01' existing = {
  name: foundryName
}
resource deploymentWriter 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'codesigning-model-deployment-writer')
  properties: {
    roleName: 'CodeSigning Model Deployment Writer ${resourceGroup().name}'
    description: 'Create/update model deployments on the assigned account; no deletion or key access.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: ['Microsoft.CognitiveServices/accounts/deployments/write']
      notActions: []
      dataActions: []
      notDataActions: []
    }]
  }
}
resource assignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(foundry.id, appIdentityPrincipalId, deploymentWriter.id)
  scope: foundry
  properties: {
    principalId: appIdentityPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: deploymentWriter.id
  }
}

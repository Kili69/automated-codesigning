targetScope = 'subscription'
param resourceGroupName string
param appIdentityPrincipalId string

var quotaReader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'bba48692-92b0-4667-a9ad-c31c7b334ac2')
resource assignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(subscription().id, resourceGroupName, 'codesigning-model-quota-reader')
  properties: {
    principalId: appIdentityPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: quotaReader
  }
}

targetScope = 'resourceGroup'

import { resourceNames } from './resource-names.bicep'

param location string
param owner string
@minLength(12)
@maxLength(12)
param suffix string
@maxLength(30)
param resourceBaseName string = ''
param storageName string
param vnetName string
param foundryName string
param foundryDeployment string = 'code-review'
param deployJob bool = false
param workerImage string = ''
@description('Opt-in only after worker-events.bicep, coordinated code rollout and Web outbox activation. Existing schedules remain the default.')
param eventDriven bool = false

var tags = { CodeSigningOwner: owner, Workload: 'CodeSigning-Pilot' }
var names = resourceNames(resourceBaseName, suffix)
var queueName = 'code-analysis'
var blobReader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
var blobContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var queueContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '974c5e8b-45b9-4653-ba55-5f855dd0fb88')
var acrPull = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
var openAiUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd')

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = { name: foundryName }

resource storage 'Microsoft.Storage/storageAccounts@2025-01-01' existing = { name: storageName }
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' existing = { parent: storage, name: 'default' }
resource readContainers 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' existing = [
  for name in ['uploads', 'manifests']: { parent: blobs, name: name }
]
resource writeContainers 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' existing = [
  for name in ['reports', 'audit']: { parent: blobs, name: name }
]
resource vnet 'Microsoft.Network/virtualNetworks@2024-07-01' existing = { name: vnetName }
resource workerSubnet 'Microsoft.Network/virtualNetworks/subnets@2024-07-01' existing = { parent: vnet, name: 'snet-analysis' }
resource endpointSubnet 'Microsoft.Network/virtualNetworks/subnets@2024-07-01' existing = { parent: vnet, name: 'snet-private-endpoints' }
resource queueService 'Microsoft.Storage/storageAccounts/queueServices@2025-01-01' existing = { parent: storage, name: 'default' }
resource queues 'Microsoft.Storage/storageAccounts/queueServices/queues@2025-01-01' = [
  for name in [queueName, '${queueName}-poison']: { parent: queueService, name: name }
]
resource queueDns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.queue.${environment().suffixes.storage}'
  location: 'global'
  tags: tags
}
resource queueLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: queueDns
  name: 'codesigning'
  location: 'global'
  properties: { registrationEnabled: false, virtualNetwork: { id: vnet.id } }
}
resource queueEndpoint 'Microsoft.Network/privateEndpoints@2024-07-01' = {
  name: names.queueEndpoint
  location: location
  tags: tags
  properties: {
    subnet: { id: endpointSubnet.id }
    privateLinkServiceConnections: [{
      name: 'queue'
      properties: { privateLinkServiceId: storage.id, groupIds: ['queue'] }
    }]
  }
}
resource queueZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-07-01' = {
  parent: queueEndpoint
  name: 'default'
  properties: { privateDnsZoneConfigs: [{ name: 'queue', properties: { privateDnsZoneId: queueDns.id } }] }
}
resource workerIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: names.analysisIdentity
  location: location
  tags: tags
}
resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: names.registry
  location: location
  tags: tags
  sku: { name: 'Basic' }
  properties: { adminUserEnabled: false, publicNetworkAccess: 'Enabled' }
}
resource registryRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: registry
  name: guid(registry.id, workerIdentity.id, acrPull)
  properties: { principalId: workerIdentity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: acrPull }
}
resource workerAiRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: foundry
  name: guid(foundry.id, workerIdentity.id, openAiUser)
  properties: { principalId: workerIdentity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: openAiUser }
}
resource readRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for i in range(0, 2): {
    scope: readContainers[i]
    name: guid(readContainers[i].id, workerIdentity.id, blobReader)
    properties: { principalId: workerIdentity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: blobReader }
  }
]
resource writeRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for i in range(0, 2): {
    scope: writeContainers[i]
    name: guid(writeContainers[i].id, workerIdentity.id, blobContributor)
    properties: { principalId: workerIdentity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: blobContributor }
  }
]
resource queueRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for i in range(0, 2): {
    scope: queues[i]
    name: guid(queues[i].id, workerIdentity.id, queueContributor)
    properties: { principalId: workerIdentity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: queueContributor }
  }
]
resource workerEnvironment 'Microsoft.App/managedEnvironments@2025-01-01' = {
  name: names.environment
  location: location
  tags: tags
  properties: {
    infrastructureResourceGroup: names.managedResourceGroup
    appLogsConfiguration: { destination: 'azure-monitor' }
    vnetConfiguration: { infrastructureSubnetId: workerSubnet.id, internal: true }
    workloadProfiles: [{ name: 'Consumption', workloadProfileType: 'Consumption' }]
  }
}
// Foundation provisioning can prepare networking/identity without starting a worker.
// The installer enables this job only after an executable image has been published.
resource job 'Microsoft.App/jobs@2025-01-01' = if (deployJob) {
  name: names.analysisJob
  location: location
  tags: tags
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${workerIdentity.id}': {} } }
  dependsOn: [registryRole, readRoles, writeRoles, queueRoles, queueZoneGroup, queueLink, workerAiRole]
  properties: {
    environmentId: workerEnvironment.id
    configuration: {
      triggerType: eventDriven ? 'Event' : 'Schedule'
      replicaTimeout: 3600
      replicaRetryLimit: 0
      ...(eventDriven ? {
        eventTriggerConfig: {
          parallelism: 1
          replicaCompletionCount: 1
          scale: {
            minExecutions: 0
            maxExecutions: 1
            pollingInterval: 60
            rules: [{
              name: 'analysis-queue'
              type: 'azure-queue'
              identity: workerIdentity.id
              metadata: { accountName: storage.name, queueName: queueName, queueLength: '1', queueLengthStrategy: 'visibleonly' }
            }]
          }
        }
      } : {
        scheduleTriggerConfig: { cronExpression: '* * * * *', parallelism: 1, replicaCompletionCount: 1 }
      })
      registries: [{ server: registry.properties.loginServer, identity: workerIdentity.id }]
    }
    template: {
      containers: [{
        name: 'psscriptanalyzer'
        image: workerImage
        resources: { cpu: 1, memory: '2Gi' }
        env: [
          { name: 'AZURE_STORAGE_ACCOUNT', value: storage.name }
          { name: 'ANALYSIS_QUEUE', value: queueName }
          { name: 'SIGNING_QUEUE', value: 'code-signing' }
          { name: 'WORKER_EVENT_TRIGGERS', value: eventDriven ? 'true' : 'false' }
          { name: 'AZURE_CLIENT_ID', value: workerIdentity.properties.clientId }
          { name: 'WORKER_PRINCIPAL_ID', value: workerIdentity.properties.principalId }
          { name: 'FOUNDRY_ENDPOINT', value: 'https://${foundry.name}.openai.azure.com' }
          { name: 'FOUNDRY_DEPLOYMENT', value: foundryDeployment }
          { name: 'FOUNDRY_MAX_CODE_CHARACTERS', value: '24000' }
        ]
      }]
    }
  }
}

output registryName string = registry.name
output registryHost string = registry.properties.loginServer
output jobName string = names.analysisJob
output analysisQueueName string = queueName
output workerPrincipalId string = workerIdentity.properties.principalId

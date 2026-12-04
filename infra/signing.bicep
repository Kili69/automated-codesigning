targetScope = 'resourceGroup'

import { resourceNames } from './resource-names.bicep'

param location string = resourceGroup().location
@minLength(12)
@maxLength(12)
param suffix string
@description('Use the CodeSigningBaseName resource-group tag; empty preserves legacy names.')
@maxLength(30)
param resourceBaseName string = ''
param storageName string
param vaultName string
param appIdentityPrincipalId string
@description('Immutable ACR image digest, e.g. registry.azurecr.io/signer@sha256:...')
@minLength(1)
param workerImage string
param enableSigning bool = false
@description('Schedule the signer, but require a persisted, audited certificate activation before processing.')
param enableCertificateActivation bool = false
@description('Opt-in only after worker-events.bicep and a coordinated producer/consumer rollout.')
param eventDriven bool = false

var names = resourceNames(resourceBaseName, suffix)
var useEvents = eventDriven && (enableSigning || enableCertificateActivation)
var blobReader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
var blobContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var acrPull = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
resource storage 'Microsoft.Storage/storageAccounts@2025-01-01' existing = { name: storageName }
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' existing = { parent: storage, name: 'default' }
resource decisions 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = {
  parent: blobs
  name: 'decisions'
  properties: { publicAccess: 'None' }
}
resource signed 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' existing = { parent: blobs, name: 'signed' }
resource readContainers 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' existing = [
  for name in ['uploads', 'manifests', 'reports', 'configuration']: { parent: blobs, name: name }
]
resource audit 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' existing = { parent: blobs, name: 'audit' }
resource vault 'Microsoft.KeyVault/vaults@2024-11-01' existing = { name: vaultName }
resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = { name: names.registry }
resource workerEnvironment 'Microsoft.App/managedEnvironments@2025-01-01' existing = { name: names.environment }
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: names.signingIdentity
  location: location
  tags: { CodeSigningOwner: 'codesigning-${suffix}', Workload: 'CodeSigning-Pilot' }
}
resource signingRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'codesigning-remote-sign-only')
  properties: {
    roleName: 'CodeSigning Remote Sign ${suffix}'
    description: 'Read public certificates and remotely sign digests. No secret/private-key export or certificate administration.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: []
      notActions: []
      dataActions: ['Microsoft.KeyVault/vaults/certificates/read', 'Microsoft.KeyVault/vaults/keys/sign/action']
      notDataActions: []
    }]
  }
}
resource vaultRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: vault
  name: guid(vault.id, identity.id, signingRole.id)
  properties: { principalId: identity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: signingRole.id }
}
resource smtpSecret 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = {
  parent: vault
  name: 'codesigning-smtp-auth'
  // RBAC targets an existing secret. Application settings pin password versions, never this latest marker.
  properties: {
    value: '{"state":"unconfigured","purpose":"SMTP credential bootstrap, not a password"}'
    contentType: 'application/vnd.codesigning.smtp-bootstrap+json'
  }
}
resource smtpWriteRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'codesigning-smtp-password-write')
  properties: {
    roleName: 'CodeSigning SMTP Password Write ${suffix}'
    description: 'Set SMTP password versions only. Assigned to the SMTP secret, never to the vault or certificate secrets.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{ actions: [], notActions: [], dataActions: ['Microsoft.KeyVault/vaults/secrets/setSecret/action'], notDataActions: [] }]
  }
}
resource smtpWebWrite 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: smtpSecret
  name: guid(smtpSecret.id, appIdentityPrincipalId, smtpWriteRole.id)
  properties: { principalId: appIdentityPrincipalId, principalType: 'ServicePrincipal', roleDefinitionId: smtpWriteRole.id }
}
resource smtpSignerRead 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: smtpSecret
  name: guid(smtpSecret.id, identity.id, 'smtp-read')
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
  }
}
resource readRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for i in range(0, 4): {
    scope: readContainers[i]
    name: guid(readContainers[i].id, identity.id, blobReader)
    properties: { principalId: identity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: blobReader }
  }
]
resource writeAudit 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: audit
  name: guid(audit.id, identity.id, blobContributor)
  properties: { principalId: identity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: blobContributor }
}
resource writeDecisions 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: decisions
  name: guid(decisions.id, identity.id, blobContributor)
  properties: { principalId: identity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: blobContributor }
}
resource writeSigned 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: signed
  name: guid(signed.id, identity.id, blobContributor)
  properties: { principalId: identity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: blobContributor }
}
resource webDecisions 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: decisions
  name: guid(decisions.id, appIdentityPrincipalId, blobContributor)
  properties: { principalId: appIdentityPrincipalId, principalType: 'ServicePrincipal', roleDefinitionId: blobContributor }
}
resource webSigned 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: signed
  name: guid(signed.id, appIdentityPrincipalId, blobReader)
  properties: { principalId: appIdentityPrincipalId, principalType: 'ServicePrincipal', roleDefinitionId: blobReader }
}
resource registryRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: registry
  name: guid(registry.id, identity.id, acrPull)
  properties: { principalId: identity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: acrPull }
}
resource job 'Microsoft.App/jobs@2025-01-01' = {
  name: names.signingJob
  location: location
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${identity.id}': {} } }
  dependsOn: [vaultRole, readRoles, writeAudit, writeDecisions, writeSigned, registryRole, smtpSignerRead]
  properties: {
    environmentId: workerEnvironment.id
    configuration: {
      triggerType: useEvents ? 'Event' : enableSigning || enableCertificateActivation ? 'Schedule' : 'Manual'
      replicaTimeout: 600
      replicaRetryLimit: 0
      ... (useEvents ? {
        eventTriggerConfig: {
          parallelism: 1
          replicaCompletionCount: 1
          scale: {
            minExecutions: 0
            maxExecutions: 1
            pollingInterval: 60
            rules: [{
              name: 'signing-queue'
              type: 'azure-queue'
              identity: identity.id
              metadata: { accountName: storage.name, queueName: 'code-signing', queueLength: '1', queueLengthStrategy: 'visibleonly' }
            }]
          }
        }
      } : enableSigning || enableCertificateActivation ? {
        scheduleTriggerConfig: { cronExpression: '* * * * *', parallelism: 1, replicaCompletionCount: 1 }
      } : {
        manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
      })
      registries: [{ server: registry.properties.loginServer, identity: identity.id }]
    }
    template: {
      containers: [{
        name: 'signer'
        image: workerImage
        resources: { cpu: 1, memory: '2Gi' }
        env: [
          { name: 'AZURE_STORAGE_ACCOUNT', value: storage.name }
          { name: 'KEY_VAULT_URI', value: vault.properties.vaultUri }
          { name: 'AZURE_CLIENT_ID', value: identity.properties.clientId }
          { name: 'WORKER_PRINCIPAL_ID', value: identity.properties.principalId }
          { name: 'ENTRA_TENANT_ID', value: tenant().tenantId }
          { name: 'SIGNING_ENABLED', value: enableSigning ? 'true' : 'false' }
          { name: 'SIGNING_AUTO_ACTIVATE', value: enableCertificateActivation ? 'true' : 'false' }
          { name: 'SIGNING_QUEUE', value: 'code-signing' }
          { name: 'WORKER_EVENT_TRIGGERS', value: useEvents ? 'true' : 'false' }
        ]
      }]
    }
  }
}

output jobName string = job.name
output signingPrincipalId string = identity.properties.principalId

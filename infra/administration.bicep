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
param appIdentityPrincipalId string

var tags = { CodeSigningOwner: owner, Workload: 'CodeSigning-Pilot' }
var names = resourceNames(resourceBaseName, suffix)
var blobContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')

resource storage 'Microsoft.Storage/storageAccounts@2025-01-01' existing = { name: storageName }
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' existing = { parent: storage, name: 'default' }
resource configuration 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = {
  parent: blobs
  name: 'configuration'
  properties: {
    publicAccess: 'None'
    defaultEncryptionScope: '$account-encryption-key'
    denyEncryptionScopeOverride: false
  }
}
resource configurationRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(configuration.id, appIdentityPrincipalId, blobContributor)
  scope: configuration
  properties: {
    principalId: appIdentityPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: blobContributor
  }
}
resource audit 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' existing = { parent: blobs, name: 'audit' }
resource auditRetentionRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'codesigning-audit-retention')
  properties: {
    roleName: 'CodeSigning Audit Retention ${suffix}'
    description: 'Read, create and lock the audit retention policy only; no delete or extend permission.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: [
          'Microsoft.Storage/storageAccounts/blobServices/containers/read'
          'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/read'
          'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/write'
          'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/lock/action'
        ]
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
  }
}
resource auditRetentionAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(audit.id, appIdentityPrincipalId, auditRetentionRole.id)
  scope: audit
  properties: {
    principalId: appIdentityPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: auditRetentionRole.id
  }
}
resource certificateRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'codesigning-certificate-management')
  properties: {
    roleName: 'CodeSigning Certificates ${suffix}'
    description: 'Certificate lifecycle only: no key signing, secrets, export, backup or purge.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: []
        notActions: []
        dataActions: [
          'Microsoft.KeyVault/vaults/certificates/read'
          'Microsoft.KeyVault/vaults/certificates/create/action'
          'Microsoft.KeyVault/vaults/certificates/import/action'
          'Microsoft.KeyVault/vaults/certificates/update/action'
          'Microsoft.KeyVault/vaults/certificates/delete'
        ]
        notDataActions: []
      }
    ]
  }
}
resource vnet 'Microsoft.Network/virtualNetworks@2024-07-01' existing = { name: vnetName }
resource dns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
  tags: tags
}
resource link 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: dns
  name: 'codesigning'
  location: 'global'
  tags: tags
  properties: { registrationEnabled: false, resolutionPolicy: 'Default', virtualNetwork: { id: vnet.id } }
}
module vault 'br/public:avm/res/key-vault/vault:0.14.2' = {
  params: {
    name: names.vault
    location: location
    tags: tags
    enableTelemetry: false
    sku: 'standard'
    enableRbacAuthorization: true
    enableVaultForDeployment: false
    enableVaultForTemplateDeployment: false
    enableVaultForDiskEncryption: false
    enableSoftDelete: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 90
    publicNetworkAccess: 'Disabled'
    networkAcls: { defaultAction: 'Deny', bypass: 'None' }
    privateEndpoints: [
      {
        name: names.vaultEndpoint
        subnetResourceId: '${vnet.id}/subnets/snet-private-endpoints'
        enableTelemetry: false
        privateDnsZoneGroup: {
          privateDnsZoneGroupConfigs: [{ privateDnsZoneResourceId: dns.id }]
        }
      }
    ]
    roleAssignments: [
      {
        principalId: appIdentityPrincipalId
        principalType: 'ServicePrincipal'
        roleDefinitionIdOrName: certificateRole.id
      }
    ]
  }
}
output keyVaultUri string = vault.outputs.uri

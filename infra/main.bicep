targetScope = 'resourceGroup'

import { resourceNames } from './resource-names.bicep'

@description('Region shared by compute, network, storage and Foundry.')
param location string
@description('Solution ownership marker.')
param owner string
@description('Deterministic lowercase suffix.')
@minLength(12)
@maxLength(12)
param suffix string
@description('Validated functional base name; empty preserves legacy resource names.')
@maxLength(30)
param resourceBaseName string = ''
@description('Single Entra tenant.')
param tenantId string
@description('Entra SPA and API client ID.')
param clientId string
@description('Existing Entra security-group IDs; membership is checked transitively through Graph.')
param requestorGroupId string = ''
param approverGroupId string = ''
param auditorGroupId string = ''
@description('Website heading; editable after installation through SITE_TITLE.')
@minLength(1)
@maxLength(100)
param siteTitle string = 'Automated Code signature'
@description('Canonical private IPv4 /24.')
param networkCidr string
@description('Dedicated delegated /26.')
param appSubnetCidr string
@description('Separate nondelegated /26.')
param endpointSubnetCidr string
@description('OpenAI model supporting chat completions and JSON schema.')
param modelName string
@description('Pinned model version.')
param modelVersion string
@description('Deployment SKU (regional Standard or DataZoneStandard).')
@allowed(['Standard', 'DataZoneStandard'])
param modelSku string = 'DataZoneStandard'
@description('Capacity units verified by installer.')
@minValue(1)
param modelCapacity int = 10
@description('Enable website authentication only after Entra trusts the login identity. Installer enables it in a second stage.')
param enableWebsiteAuthentication bool = true
@description('Reserve worker subnet and prepare private queue, registry and worker environment. Application activation is a separate installer step.')
param enablePowerShellAnalysis bool = false
@description('Prepare private certificate vault and app-only configuration storage; installer activates administration after code deployment.')
param enableAdministration bool = false
param workerSubnetCidr string = cidrSubnet(networkCidr, 27, 4)

var tags = { CodeSigningOwner: owner, Workload: 'CodeSigning-Pilot' }
var names = resourceNames(resourceBaseName, suffix)
var blobContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var openAiUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd')
var rgReader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'acdd72a7-3385-48ef-bd42-f606fba81ae7')
var containerNames = ['uploads', 'manifests', 'reports', 'audit', 'signed']

resource loginIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: names.loginIdentity
  location: location
  tags: tags
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-07-01' = {
  name: names.vnet
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [networkCidr] }
    subnets: concat([
      {
        name: 'snet-app'
        properties: {
          addressPrefix: appSubnetCidr
          delegations: [
            { name: 'app-service', properties: { serviceName: 'Microsoft.Web/serverFarms' } }
          ]
        }
      }
      {
        name: 'snet-private-endpoints'
        properties: {
          addressPrefix: endpointSubnetCidr
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ], enablePowerShellAnalysis ? [
      {
        name: 'snet-analysis'
        properties: {
          addressPrefix: workerSubnetCidr
          delegations: [{ name: 'container-apps', properties: { serviceName: 'Microsoft.App/environments' } }]
        }
      }
    ] : [])
  }
}

resource storage 'Microsoft.Storage/storageAccounts@2025-01-01' = {
  // checkov:skip=CKV_AZURE_36: Private endpoint only; trusted-service firewall bypass is intentionally disabled.
  // checkov:skip=CKV_AZURE_43: Installer validates the lowercase alphanumeric name and the 24-character limit.
  // checkov:skip=CKV_AZURE_206: Approved LRS pilot, not a highly available production archive.
  name: names.storage
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    allowCrossTenantReplication: false
    defaultToOAuthAuthentication: true
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    publicNetworkAccess: 'Disabled'
    networkAcls: { defaultAction: 'Deny', bypass: 'None' }
  }
}
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' = {
  parent: storage
  name: 'default'
  properties: {
    isVersioningEnabled: true
    deleteRetentionPolicy: { enabled: true, days: 7 }
    containerDeleteRetentionPolicy: { enabled: true, days: 7 }
  }
}
resource containers 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = [
  for name in containerNames: {
    parent: blobs
    name: name
    properties: { publicAccess: 'None' }
  }
]
resource dns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.blob.${environment().suffixes.storage}'
  location: 'global'
  tags: tags
}
resource link 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: dns
  name: 'codesigning'
  location: 'global'
  tags: tags
  properties: { registrationEnabled: false, virtualNetwork: { id: vnet.id } }
}
resource endpoint 'Microsoft.Network/privateEndpoints@2024-07-01' = {
  name: names.blobEndpoint
  location: location
  tags: tags
  properties: {
    subnet: { id: '${vnet.id}/subnets/snet-private-endpoints' }
    privateLinkServiceConnections: [
      {
        name: 'blob'
        properties: { privateLinkServiceId: storage.id, groupIds: ['blob'] }
      }
    ]
  }
}
resource zoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-07-01' = {
  parent: endpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [{ name: 'blob', properties: { privateDnsZoneId: dns.id } }]
  }
}

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
  // checkov:skip=CKV_AZURE_134: Public Entra-authenticated Foundry was explicitly approved for this pilot.
  name: names.foundry
  location: location
  tags: tags
  kind: 'AIServices'
  identity: { type: 'SystemAssigned' }
  sku: { name: 'S0' }
  properties: {
    allowProjectManagement: true
    customSubDomainName: names.foundry
    disableLocalAuth: true
    publicNetworkAccess: 'Enabled'
  }
}
resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' = {
  parent: foundry
  name: 'codesigning'
  location: location
  identity: { type: 'SystemAssigned' }
  tags: tags
  properties: { displayName: 'CodeSigning', description: 'Code review pilot; no code execution.' }
}
resource model 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  // Foundry account child writes cannot run concurrently.
  dependsOn: [project]
  parent: foundry
  name: 'code-review'
  sku: { name: modelSku, capacity: modelCapacity }
  properties: {
    model: { format: 'OpenAI', name: modelName, version: modelVersion }
    versionUpgradeOption: 'NoAutoUpgrade'
  }
}
resource plan 'Microsoft.Web/serverfarms@2024-11-01' = {
  // checkov:skip=CKV_AZURE_225: Approved single-instance B1 pilot; zone redundancy requires a different plan.
  name: names.appPlan
  location: location
  tags: tags
  kind: 'linux'
  sku: { name: 'B1', tier: 'Basic', capacity: 1 }
  properties: { reserved: true }
}
resource app 'Microsoft.Web/sites@2024-11-01' = {
  // checkov:skip=CKV_AZURE_16: Mixed SystemAssigned, UserAssigned identity is configured; this check only recognizes a single identity type.
  // checkov:skip=CKV_AZURE_17: Interactive browser users authenticate with Entra PKCE, not client certificates.
  // checkov:skip=CKV_AZURE_212: Approved single-instance B1 pilot; no production failover claim.
  // checkov:skip=CKV_AZURE_222: Public Entra-protected web UI was explicitly approved; only Storage is network-private.
  name: names.app
  location: location
  tags: tags
  kind: 'app,linux'
  identity: {
    type: 'SystemAssigned, UserAssigned'
    userAssignedIdentities: { '${loginIdentity.id}': {} }
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    publicNetworkAccess: 'Enabled'
    virtualNetworkSubnetId: '${vnet.id}/subnets/snet-app'
    siteConfig: {
      linuxFxVersion: 'NODE|24-lts'
      appCommandLine: 'node dist/src/server.js'
      alwaysOn: true
      http20Enabled: true
      healthCheckPath: '/healthz'
      ftpsState: 'Disabled'
      minTlsVersion: '1.2'
      scmMinTlsVersion: '1.2'
      appSettings: concat([
        { name: 'NODE_ENV', value: 'production' }
        { name: 'SCM_DO_BUILD_DURING_DEPLOYMENT', value: 'false' }
        { name: 'WEBSITE_RUN_FROM_PACKAGE', value: '1' }
        { name: 'LOCAL_UPLOAD_TEST', value: 'false' }
        { name: 'LOCAL_WORKFLOW_SIMULATION', value: 'false' }
        { name: 'CLOUD_PILOT', value: 'true' }
        { name: 'ASYNC_POWERSHELL_ANALYSIS', value: 'false' }
        { name: 'ADMINISTRATION_ENABLED', value: 'false' }
        { name: 'ACCESS_POLICY_ENABLED', value: enableAdministration ? 'true' : 'false' }
        { name: 'SITE_TITLE', value: siteTitle }
        { name: 'AZURE_SUBSCRIPTION_ID', value: subscription().subscriptionId }
        { name: 'AZURE_RESOURCE_GROUP', value: resourceGroup().name }
        { name: 'ENTRA_TENANT_ID', value: tenantId }
        { name: 'ENTRA_CLIENT_ID', value: clientId }
        { name: 'ENTRA_REQUESTOR_GROUP_ID', value: requestorGroupId }
        { name: 'ENTRA_APPROVER_GROUP_ID', value: approverGroupId }
        { name: 'ENTRA_AUDITOR_GROUP_ID', value: auditorGroupId }
        { name: 'OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID', value: loginIdentity.properties.clientId }
        { name: 'AZURE_STORAGE_ACCOUNT', value: storage.name }
        { name: 'FOUNDRY_ENDPOINT', value: 'https://${foundry.name}.openai.azure.com' }
        { name: 'FOUNDRY_DEPLOYMENT', value: model.name }
        { name: 'FOUNDRY_MAX_CODE_CHARACTERS', value: '24000' }
      ], enableAdministration ? [{ name: 'KEY_VAULT_URI', value: 'https://${names.vault}${environment().suffixes.keyvaultDns}/' }] : [])
    }
  }
}
resource stickySettings 'Microsoft.Web/sites/config@2024-11-01' = {
  // checkov:skip=CKV_AZURE_13: slotConfigNames has no authentication schema; authsettingsV2 is configured in website-auth.bicep.
  // checkov:skip=CKV_AZURE_65: slotConfigNames contains sticky setting names, not logging configuration.
  // checkov:skip=CKV_AZURE_80: slotConfigNames has no runtime schema; the parent site uses Node 24.
  // checkov:skip=CKV_AZURE_66: slotConfigNames contains sticky setting names, not request tracing configuration.
  // checkov:skip=CKV_AZURE_63: slotConfigNames contains sticky setting names, not HTTP logging configuration.
  // checkov:skip=CKV_AZURE_222: Network access belongs to the parent site; public Entra-protected browser access was approved.
  // checkov:skip=CKV_AZURE_88: slotConfigNames has no storage schema; the application uses private Blob Storage.
  parent: app
  name: 'slotConfigNames'
  properties: { appSettingNames: ['OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID'] }
}
module websiteAuth './website-auth.bicep' = if (enableWebsiteAuthentication) {
  name: 'codesigning-website-auth'
  params: {
    appName: app.name
    tenantId: tenantId
    clientId: clientId
  }
}
resource ftpPublishing 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-11-01' = {
  parent: app
  name: 'ftp'
  properties: { allow: false }
}
resource scmPublishing 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-11-01' = {
  parent: app
  name: 'scm'
  properties: { allow: false }
}
resource blobRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for i in range(0, 4): {
    name: guid(containers[i].id, app.id, blobContributor)
    scope: containers[i]
    properties: {
      principalId: app.identity.principalId
      principalType: 'ServicePrincipal'
      roleDefinitionId: blobContributor
    }
  }
]
resource aiRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(foundry.id, app.id, openAiUser)
  scope: foundry
  properties: {
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: openAiUser
  }
}
resource administrationReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, app.id, rgReader)
  properties: {
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: rgReader
  }
}
module modelManagement './model-management.bicep' = if (enableAdministration) {
  name: 'codesigning-model-management'
  params: {
    foundryName: foundry.name
    appIdentityPrincipalId: app.identity.principalId
  }
}
module analysis './analysis.bicep' = if (enablePowerShellAnalysis) {
  name: 'codesigning-analysis-foundation'
  dependsOn: [containers]
  params: {
    location: location
    owner: owner
    suffix: suffix
    resourceBaseName: resourceBaseName
    storageName: storage.name
    vnetName: vnet.name
    foundryName: foundry.name
    foundryDeployment: model.name
  }
}
module administration './administration.bicep' = if (enableAdministration) {
  dependsOn: [containers]
  params: {
    location: location
    owner: owner
    suffix: suffix
    resourceBaseName: resourceBaseName
    storageName: storage.name
    vnetName: vnet.name
    appIdentityPrincipalId: app.identity.principalId
  }
}

output appName string = app.name
output appUrl string = 'https://${app.properties.defaultHostName}'
output storageName string = storage.name
output foundryName string = foundry.name
output vnetId string = vnet.id
output loginIdentityPrincipalId string = loginIdentity.properties.principalId
output appIdentityPrincipalId string = app.identity.principalId
output analysisRegistryName string = analysis.?outputs.registryName ?? ''
output keyVaultUri string = administration.?outputs.keyVaultUri ?? ''

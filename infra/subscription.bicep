targetScope = 'subscription'

@description('All Azure resources are deployed into this single resource group.')
param resourceGroupName string
@description('Region; no automatic region fallback.')
param location string
@description('Deterministic solution ownership marker.')
param owner string
@description('Resource names suffix.')
param suffix string
@description('Validated functional base name; empty preserves legacy resource names.')
@maxLength(30)
param resourceBaseName string = ''
@description('Entra tenant ID.')
param tenantId string
@description('Entra SPA client ID.')
param clientId string
@description('Existing Entra security-group IDs; editable through installer or App Service settings.')
param requestorGroupId string = ''
param approverGroupId string = ''
param auditorGroupId string = ''
@description('Heading shown consistently on all website pages.')
@minLength(1)
@maxLength(100)
param siteTitle string = 'Automated Code signature'
@description('Private canonical IPv4 /24 address space.')
param networkCidr string
@description('Dedicated App Service integration /26.')
param appSubnetCidr string
@description('Dedicated private endpoint /26.')
param endpointSubnetCidr string
@description('Explicit OpenAI model name with structured output support.')
param modelName string
@description('Explicit model version.')
param modelVersion string
@description('Model deployment SKU: regional Standard or EU/US DataZoneStandard; no Global SKU.')
@allowed(['Standard', 'DataZoneStandard'])
param modelSku string = 'DataZoneStandard'
@description('Model capacity units, subject to regional quota.')
@minValue(1)
param modelCapacity int = 10
@description('Installer prepares the federated credential before enabling this gate.')
param enableWebsiteAuthentication bool = true
param enablePowerShellAnalysis bool = false
param enableAdministration bool = false
param workerSubnetCidr string = cidrSubnet(networkCidr, 27, 4)

resource group 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: resourceGroupName
  location: location
  tags: {
    CodeSigningOwner: owner
    EntraClientId: clientId
    Workload: 'CodeSigning-Pilot'
    CodeSigningBaseName: resourceBaseName
  }
}

module solution './main.bicep' = {
  name: 'codesigning-resources'
  scope: group
  params: {
    location: location
    owner: owner
    suffix: suffix
    resourceBaseName: resourceBaseName
    tenantId: tenantId
    clientId: clientId
    requestorGroupId: requestorGroupId
    approverGroupId: approverGroupId
    auditorGroupId: auditorGroupId
    siteTitle: siteTitle
    networkCidr: networkCidr
    appSubnetCidr: appSubnetCidr
    endpointSubnetCidr: endpointSubnetCidr
    modelName: modelName
    modelVersion: modelVersion
    modelSku: modelSku
    modelCapacity: modelCapacity
    enableWebsiteAuthentication: enableWebsiteAuthentication
    enablePowerShellAnalysis: enablePowerShellAnalysis
    enableAdministration: enableAdministration
    workerSubnetCidr: workerSubnetCidr
  }
}

module modelQuota './model-quota.bicep' = if (enableAdministration) {
  name: 'codesigning-model-quota'
  params: {
    resourceGroupName: resourceGroupName
    appIdentityPrincipalId: solution.outputs.appIdentityPrincipalId
  }
}
output appName string = solution.outputs.appName
output appUrl string = solution.outputs.appUrl
output storageName string = solution.outputs.storageName
output foundryName string = solution.outputs.foundryName
output vnetId string = solution.outputs.vnetId
output loginIdentityPrincipalId string = solution.outputs.loginIdentityPrincipalId
output appIdentityPrincipalId string = solution.outputs.appIdentityPrincipalId
output analysisRegistryName string = solution.outputs.analysisRegistryName
output keyVaultUri string = solution.outputs.keyVaultUri

targetScope = 'resourceGroup'

@description('Existing App Service protected by platform authentication.')
param appName string
@description('Single workforce tenant allowed to sign in.')
param tenantId string
@description('Entra web/SPA application client ID.')
param clientId string

resource app 'Microsoft.Web/sites@2024-11-01' existing = {
  name: appName
}
resource authentication 'Microsoft.Web/sites/config@2024-11-01' = {
  // checkov:skip=CKV_AZURE_13: This legacy check does not recognize authsettingsV2; platform.enabled and requireAuthentication are true.
  // checkov:skip=CKV_AZURE_65: authsettingsV2 has no detailed error logging schema.
  // checkov:skip=CKV_AZURE_80: authsettingsV2 has no runtime schema; the parent site uses Node 24.
  // checkov:skip=CKV_AZURE_66: authsettingsV2 has no request tracing schema.
  // checkov:skip=CKV_AZURE_63: authsettingsV2 has no HTTP logging schema.
  // checkov:skip=CKV_AZURE_222: Network access belongs to the parent site; public Entra-protected browser access was approved.
  // checkov:skip=CKV_AZURE_88: authsettingsV2 has no storage schema; the application uses private Blob Storage.
  parent: app
  name: 'authsettingsV2'
  properties: {
    platform: { enabled: true, runtimeVersion: '~1' }
    globalValidation: {
      requireAuthentication: true
      unauthenticatedClientAction: 'RedirectToLoginPage'
      redirectToProvider: 'azureActiveDirectory'
      excludedPaths: ['/healthz', '/readyz']
    }
    httpSettings: { requireHttps: true }
    login: {
      tokenStore: { enabled: false }
      preserveUrlFragmentsForLogins: false
    }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          clientId: clientId
          openIdIssuer: uri(environment().authentication.loginEndpoint, '${tenantId}/v2.0')
          clientSecretSettingName: 'OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID'
        }
        login: {
          loginParameters: ['scope=openid profile email', 'response_type=code id_token']
        }
        validation: {
          allowedAudiences: [clientId, 'api://${clientId}']
          defaultAuthorizationPolicy: {
            allowedApplications: []
          }
        }
      }
    }
  }
}

#Requires -Version 7.4
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'scripts\Azure-Network.ps1')
. (Join-Path $root 'scripts\Azure-ResourceNames.ps1')

function Assert-Equal {
    param($Actual, $Expected, [string]$Name)
    if ($Actual -ne $Expected) { throw "$Name : expected '$Expected', got '$Actual'" }
}
function Assert-Throws {
    param([scriptblock]$Action, [string]$Name)
    $threw = $false
    try { & $Action | Out-Null } catch { $threw = $true }
    if (-not $threw) { throw "Expected failure: $Name" }
}

foreach ($path in @('scripts\install-codesigning.ps1', 'scripts\Setup-Email.ps1', 'scripts\Codesigning-Branding.ps1', 'scripts\Update-Azure.ps1', 'scripts\Azure-Network.ps1', 'scripts\Azure-ResourceNames.ps1', 'scripts\Installation-Package.ps1', 'scripts\Release-Package.ps1', 'test\infrastructure.test.ps1')) {
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $path), [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { throw ($errors | Out-String) }
}
Assert-Equal (Test-CidrOverlap '172.16.0.0/24' '172.16.0.0/16') $true 'supernet collision'
Assert-Equal (Test-CidrOverlap '172.16.0.0/24' '172.16.0.128/25') $true 'subnet collision'
Assert-Equal (Test-CidrOverlap '172.16.0.0/24' '172.16.1.0/24') $false 'adjacent blocks'
Assert-Equal (Test-CidrOverlap '172.16.0.0/24' '10.0.0.0/8') $false 'different blocks'
Assert-Equal (Test-CidrOverlap '172.16.0.0/24' '0.0.0.0/0') $true 'default route overlap'
foreach ($bad in @('172.16.0.1/24', '172.16.0.0/25', '8.8.8.0/24', '172.016.0.0/24', '256.1.1.0/24', '172.16.0.0/33', '::1/24')) {
    Assert-Throws { Assert-PilotNetwork $bad } "invalid $bad"
}
$subnets = Get-PilotSubnets '172.16.0.0/24'
Assert-Equal $subnets.App '172.16.0.0/26' 'app subnet'
Assert-Equal $subnets.PrivateEndpoints '172.16.0.64/26' 'private endpoint subnet'
Assert-Equal $subnets.Analysis '172.16.0.128/27' 'delegated worker subnet'
$otherNetwork = [pscustomobject]@{ id = 'other'; addressSpace = @{ addressPrefixes = @('172.16.0.0/16', '2001:db8::/32') } }
Assert-Equal @(Get-NetworkConflicts '172.16.0.0/24' @($otherNetwork)).Count 1 'inventory detects collision'
$ownNetwork = [pscustomobject]@{ id = 'own'; addressSpace = @{ addressPrefixes = @('172.16.0.0/24') } }
Assert-Equal @(Get-NetworkConflicts '172.16.0.0/24' @($ownNetwork) 'own').Count 0 'own network idempotency'
Assert-Throws { Get-NetworkConflicts '172.16.1.0/24' @($ownNetwork) 'own' } 'own network cannot move'
& {
    . (Join-Path $root 'scripts\Codesigning-Branding.ps1')
    $brandingRoot = Join-Path ([IO.Path]::GetTempPath()) "codesigning-branding-$([guid]::NewGuid().ToString('N'))"
    $null = New-Item -ItemType Directory -Path $brandingRoot
    try {
        $image = Join-Path $root 'public\yeti-logo.png'
        $bad = Join-Path $brandingRoot 'unsafe.svg'
        Set-Content -LiteralPath $bad -Value '<svg onload="alert(1)"></svg>'
        Assert-Throws { Get-CodesigningBrandingImages -LogoIconPath $bad } 'active image content is rejected before upload'
        Assert-Throws { Get-CodesigningBrandingImages -LogoIconPath (Join-Path $brandingRoot 'missing.png') } 'missing local image fails explicitly'
        $calls = [Collections.Generic.List[string]]::new()
        $bytes = [IO.File]::ReadAllBytes($image)
        function az { $calls.Add('token'); $global:LASTEXITCODE = 0; return '{"accessToken":"synthetic"}' }
        function Invoke-RestMethod {
            param($Uri, $Method, $Headers, $ContentType, $Body)
            if ($Uri -ne 'https://app-test.scm.azurewebsites.net/api/command') { throw 'Unexpected branding host' }
            $calls.Add(($Body | ConvertFrom-Json).command)
            return @{ ExitCode = 0 }
        }
        function Invoke-WebRequest {
            param($Uri, $Method, $Headers, $InFile, $ContentType)
            if ($Uri -notmatch '^https://app-test.scm.azurewebsites.net/api/vfs/data/codesigning-branding/(logo|background)(-[a-f0-9]{32})?$') { throw 'Unexpected branding path' }
            $calls.Add([string]$Method)
            return @{ Content = $bytes }
        }
        Set-CodesigningBranding -SubscriptionId '44444444-4444-4444-8444-444444444444' -WebAppName 'app-test'
        Assert-Equal $calls.Count 0 'omitted optional images preserve existing branding without Azure calls'
        Set-CodesigningBranding -SubscriptionId '44444444-4444-4444-8444-444444444444' -WebAppName 'app-test' -LogoIconPath $image -WhatIf
        Assert-Equal $calls.Count 0 'branding preview obtains no token and writes nothing'
        Set-CodesigningBranding -SubscriptionId '44444444-4444-4444-8444-444444444444' -WebAppName 'app-test' -LogoIconPath $image -BackgroundImagePath $image
        Assert-Equal @($calls | Where-Object { $_ -eq 'Put' }).Count 2 'both local images are uploaded'
        Assert-Equal @($calls | Where-Object { $_ -like 'mv -f -- *' }).Count 2 'verified staged images are activated outside the app package'
        $calls.Clear()
        Set-CodesigningBranding -SubscriptionId '44444444-4444-4444-8444-444444444444' -WebAppName 'app-test' -LogoIconPath $image
        Assert-Equal @($calls | Where-Object { $_ -eq 'Put' }).Count 1 'logo icon can be updated independently'
        Assert-Equal @($calls | Where-Object { $_ -like 'mv -f -- background-*' }).Count 0 'logo-only update preserves the background'
    } finally { Remove-Item -LiteralPath $brandingRoot -Recurse -Force }
}
Write-Host 'PASS: PowerShell parser and IPv4 range/subnet/collision tests.'
$testSuffix = '123456abcdef'
foreach ($base in @('codesigning', 'A-B', ('a' * 30), 'finance-code-signing')) {
    $names = Get-AzureResourceNames -Suffix $testSuffix -BaseName $base
    Assert-Equal ($names.Storage -cmatch '^[a-z0-9]{3,24}$') $true 'Storage uses only lowercase alphanumeric characters within 24 characters'
    Assert-Equal ($names.Vault -cmatch '^[a-z][a-z0-9-]{1,22}[a-z0-9]$') $true 'Key Vault respects its 24-character limit'
    Assert-Equal ($names.Vault.Contains('--')) $false 'Key Vault has no consecutive hyphens'
    Assert-Equal ($names.Registry -cmatch '^[a-z0-9]{5,50}$') $true 'ACR respects its alphanumeric naming rules'
    foreach ($key in @('App', 'AppPlan', 'Foundry', 'Vnet', 'Environment', 'LoginIdentity', 'AnalysisIdentity',
        'SigningIdentity', 'AnalysisJob', 'SigningJob', 'BlobEndpoint', 'QueueEndpoint', 'VaultEndpoint')) {
        Assert-Equal ($names[$key] -cmatch '^[a-z][a-z0-9-]{0,62}[a-z0-9]$') $true "$key has a valid resource name"
        Assert-Equal ($names[$key].EndsWith($testSuffix)) $true "$key retains the stable identifier"
    }
}
foreach ($bad in @(' ', 'a', '-name', 'name-', 'two--hyphens', 'under_score', 'has space', '1start', ('a' * 31), 'nämé')) {
    Assert-Throws { Get-AzureResourceNames -Suffix $testSuffix -BaseName $bad } "invalid base name $bad"
}
$legacyNames = Get-AzureResourceNames -Suffix $testSuffix
Assert-Equal $legacyNames.App "app-cs-$testSuffix" 'legacy App Service name preserved'
Assert-Equal $legacyNames.Storage "stcs$testSuffix" 'legacy storage name preserved'
Assert-Equal $legacyNames.AnalysisJob "job-pssa-$testSuffix" 'legacy analysis job name preserved'
Assert-Equal $legacyNames.LoginIdentity "id-login-$testSuffix" 'legacy login identity name preserved'
Assert-Equal (Get-AzureResourceNames -Suffix $testSuffix -BaseName ' Code-Signing ').BaseName 'code-signing' 'base name normalized once'
Write-Host 'PASS: resource-type naming constraints, normalization, shortening and legacy names.'
& {
    $subscription = '44444444-4444-4444-8444-444444444444'
    $tenant = '11111111-1111-4111-8111-111111111111'
    $client = '22222222-2222-4222-8222-222222222222'
    $principal = '33333333-3333-4333-8333-333333333333'
    $graphId = '88888888-8888-4888-8888-888888888888'
    $userRole = '55555555-5555-4555-8555-555555555555'
    $mailRole = '77777777-7777-4777-8777-777777777777'
    $mailboxId = '66666666-6666-4666-8666-666666666666'
    $sender = 'codesigning@example.com'
    $approver = 'approvers@example.com'
    $scopeName = "CodeSigning-Mail-$principal"
    $setup = Join-Path $root 'scripts\Setup-Email.ps1'
    $mailbox = [pscustomobject]@{ PrimarySmtpAddress=$sender; ExternalDirectoryObjectId=$mailboxId; RecipientTypeDetails='SharedMailbox' }
    $otherMailbox = [pscustomobject]@{ PrimarySmtpAddress='other@example.com'; ExternalDirectoryObjectId=$tenant; RecipientTypeDetails='UserMailbox' }
    $fixture = @{Subscription=$subscription;Tenant=$tenant;Client=$client;Principal=$principal;Graph=$graphId
        UserRole=$userRole;MailRole=$mailRole;MailboxId=$mailboxId;Sender=$sender;Approver=$approver;ScopeName=$scopeName;Mailbox=$mailbox;OtherMailbox=$otherMailbox}
    $email = @{ Scenario='fresh'; Base=''; Mailbox=$null; Scope=$null; Principal=$false; Assignments=@(); Grants=@()
        Connections=@(); Writes=[Collections.Generic.List[string]]::new(); Disconnects=0; Lookups=[Collections.Generic.List[string]]::new()
        Prerequisites=[Collections.Generic.List[string]]::new(); Answers=[Collections.Generic.Queue[string]]::new()
        Prompts=[Collections.Generic.List[string]]::new(); LagReads=0; ReadWaits=0; Publications=0; PreparationTags=$null }
    function az {
        $arguments = @($args)
        $global:LASTEXITCODE = 0
        $text = $arguments -join ' '
        $email.Lookups.Add($text)
        if ($text -match '^account (show|list)') {
            $account = @{ id=$fixture.Subscription; tenantId=$fixture.Tenant; name='Test'; state='Enabled' }
            if ($text -match '^account list') {
                $account.cloudName = 'AzureCloud'
                return ConvertTo-Json -InputObject @($account) -Compress
            }
            $account.environmentName = 'AzureCloud'
            return $account | ConvertTo-Json -Compress
        }
        if ($text -match '^account get-access-token') { return '{"accessToken":"synthetic"}' }
        if ($text -match '^group list') {
            $names = Get-AzureResourceNames -Suffix $testSuffix -BaseName $email.Base
            $managed = @{ name=$names.ManagedResourceGroup; tags=@{ CodeSigningOwner="codesigning-$testSuffix" } }
            $groups = @(@{ name='RG-CodeSigning'; tags=@{ CodeSigningOwner="codesigning-$testSuffix"; CodeSigningBaseName=$email.Base } }, $managed)
            if ($email.Scenario -eq 'untagged-group') { $groups[0].tags = @{} }
            if ($email.Scenario -eq 'managed-only') { $groups = @($managed) }
            if ($email.Scenario -eq 'ambiguous') { $groups += @{ name='RG-Other'; tags=@{ CodeSigningOwner="codesigning-$testSuffix" } } }
            return ConvertTo-Json -InputObject $groups -Depth 10 -Compress
        }
        if ($text -match '^resource list') {
            if ($email.Scenario -eq 'discovery-failed') { $global:LASTEXITCODE = 1; return }
            $groupName = $arguments[[Array]::IndexOf($arguments, '--resource-group') + 1]
            if ($groupName -like 'ME-*') { return '[]' }
            $base = if ($groupName -eq 'RG-Other') { '' } else { $email.Base }
            $names = Get-AzureResourceNames -Suffix $testSuffix -BaseName $base
            $jobs = @(@{name=$names.AnalysisJob;id="/subscriptions/$($fixture.Subscription)/resourceGroups/$groupName/providers/Microsoft.App/jobs/$($names.AnalysisJob)"})
            if ($email.Scenario -ne 'signer-missing') {
                $jobs += @{name=$names.SigningJob;id="/subscriptions/$($fixture.Subscription)/resourceGroups/$groupName/providers/Microsoft.App/jobs/$($names.SigningJob)"}
            }
            return ConvertTo-Json -InputObject $jobs -Depth 5 -Compress
        }
        if ($text -match '^tag update ') {
            $names = Get-AzureResourceNames -Suffix $testSuffix -BaseName $email.Base
            Assert-Equal $arguments[[Array]::IndexOf($arguments, '--resource-id') + 1] "/subscriptions/$($fixture.Subscription)/resourceGroups/RG-CodeSigning/providers/Microsoft.App/jobs/$($names.SigningJob)" 'publish preparation on the exact signer resource'
            Assert-Equal $arguments[[Array]::IndexOf($arguments, '--operation') + 1] 'Merge' 'preserve existing signer tags'
            Assert-Equal ($email.Grants.Count -gt 0) $true 'publish only after profile-read authorization is verified'
            if ($email.Scenario -eq 'publication-failed') { $global:LASTEXITCODE = 1; return }
            $email.PreparationTags = @{}
            for ($i = [Array]::IndexOf($arguments, '--tags') + 1; $i -lt $arguments.Count -and !$arguments[$i].StartsWith('--'); $i++) {
                $key, $value = $arguments[$i] -split '=', 2
                $email.PreparationTags[$key] = $value
            }
            $email.Publications++
            $resultTags = if ($email.Scenario -eq 'publication-mismatch') { @{} } else { $email.PreparationTags }
            return @{ properties=@{ tags=$resultTags } } | ConvertTo-Json -Depth 5 -Compress
        }
        if ($text -match '/Microsoft.App/jobs/') {
            $names = Get-AzureResourceNames -Suffix $testSuffix -BaseName $email.Base
            if (!$text.Contains("/jobs/$($names.SigningJob)?")) { throw 'Mock: setup must read the tagged installation signer job, not an analysis job.' }
            $jobTenant = if ($email.Scenario -eq 'job-tenant') { $fixture.Subscription } else { $fixture.Tenant }
            $job = @{ id="/subscriptions/$($fixture.Subscription)/resourceGroups/RG-CodeSigning/providers/Microsoft.App/jobs/$($names.SigningJob)"
                identity=@{ userAssignedIdentities=@{ '/identities/analysis'=@{}; '/identities/signer'=@{} } }
                properties=@{ template=@{ containers=@(@{ env=@(@{name='AZURE_CLIENT_ID';value=$fixture.Client},@{name='ENTRA_TENANT_ID';value=$jobTenant}) }) } }
            }
            if ($email.Scenario -in @('tagged-job', 'foreign-owner')) {
                $job.tags = @{ CodeSigningOwner = if ($email.Scenario -eq 'foreign-owner') { 'codesigning-000000000000' } else { "codesigning-$testSuffix" } }
            }
            if ($email.Scenario -eq 'foreign-job') { $job.id = $job.id -replace '/jobs/job-signing-', '/jobs/job-pssa-' }
            return $job | ConvertTo-Json -Depth 12 -Compress
        }
        if ($text -match '/identities/(analysis|signer)\?') {
            $actualClient = if ($Matches[1] -eq 'analysis' -or $email.Scenario -eq 'wrong-identity') { $fixture.Subscription } else { $fixture.Client }
            return @{ name=$Matches[1]; properties=@{ clientId=$actualClient; principalId=$fixture.Principal; tenantId=$fixture.Tenant } } | ConvertTo-Json -Compress
        }
        throw "Unexpected CLI operation in email setup: $text"
    }
    function Invoke-WebRequest {
        param($Uri, $Method, $Headers, $TimeoutSec, $Body, $ContentType)
        $email.Lookups.Add("Graph $Method $Uri")
        if ($Uri -match "/servicePrincipals/$($fixture.Principal)\?") {
            $result = @{id=$fixture.Principal;appId=$fixture.Client;servicePrincipalType='ManagedIdentity'}
        } elseif ($Uri -match '/servicePrincipals\?') {
            $result = @{value=@(@{id=$fixture.Graph;appRoles=@(
                @{id=$fixture.UserRole;value='User.Read.All';isEnabled=$true;allowedMemberTypes=@('Application')},
                @{id=$fixture.MailRole;value='Mail.Send';isEnabled=$true;allowedMemberTypes=@('Application')})})}
        } elseif ($Uri -match "/servicePrincipals/$($fixture.Principal)/appRoleAssignments") {
            $result = @{value=$email.Grants}
            if ($email.LagReads) { $email.LagReads--; $result = @{value=@()} }
            if ($email.Scenario -eq 'broad-paged' -and !$Uri.Contains('skiptoken')) {
                $result = @{value=@(); '@odata.nextLink'="https://graph.microsoft.com/v1.0/servicePrincipals/$($fixture.Principal)/appRoleAssignments?skiptoken=last"}
            }
            if ($email.Scenario -eq 'foreign-page') { $result['@odata.nextLink'] = 'https://other.invalid/token-leak' }
        } elseif ($Uri -eq "https://graph.microsoft.com/v1.0/servicePrincipals/$($fixture.Graph)/appRoleAssignedTo" -and $Method -eq 'Post') {
            $grant = $Body | ConvertFrom-Json -AsHashtable
            Assert-Equal $grant.principalId $fixture.Principal 'profile permission uses signer principal, not client or web identity'
            Assert-Equal $grant.appRoleId $fixture.UserRole 'only profile-read permission is granted through Graph'
            $email.Writes.Add('User.Read.All')
            $email.Grants += $grant
            if ($email.Scenario -eq 'profile-lag') { $email.LagReads = 1 }
            $result = $grant
        } else { throw "Unexpected Graph operation: $Method $Uri" }
        return @{Content=($result | ConvertTo-Json -Depth 15 -Compress)}
    }
    function Get-Command {
        [CmdletBinding()]
        param($Name)
        $email.Prerequisites.Add("command $Name")
        if ($Name -eq 'az' -and $email.Scenario -in @('missing-cli', 'missing-both')) { return }
        $missingCommands = @{
            'exchange-missing-commands' = @('Get-OrganizationConfig', 'Get-ManagementScope', 'Get-ManagementRoleAssignment')
            'exchange-missing-write' = @('New-ManagementScope', 'New-ManagementRoleAssignment')
            'exchange-missing-customization' = @('Enable-OrganizationCustomization')
        }
        if ($missingCommands.ContainsKey($email.Scenario) -and $Name -in $missingCommands[$email.Scenario]) { return }
        Microsoft.PowerShell.Core\Get-Command -Name $Name -ErrorAction Stop
    }
    function Get-Module {
        param($Name, [switch]$ListAvailable)
        $email.Prerequisites.Add("module $Name")
        if ($email.Scenario -in @('missing-module', 'missing-both')) { return }
        [pscustomobject]@{Version=if ($email.Scenario -eq 'old-module') { [version]'3.4.0' } else { [version]'3.5.0' }}
    }
    function Import-Module {
        param($Name, $MinimumVersion)
        $email.Prerequisites.Add("import $Name")
        if ($email.Scenario -eq 'broken-module') { throw 'Mock: ExchangeOnlineManagement could not be imported.' }
    }
    function Get-ConnectionInformation { $email.Lookups.Add('Exchange connections'); $email.Connections }
    function Connect-ExchangeOnline {
        param($AzureADAuthorizationEndpointUri, $ShowBanner)
        Assert-Equal $AzureADAuthorizationEndpointUri "https://login.microsoftonline.com/$($fixture.Tenant)" 'Exchange authentication targets discovered tenant'
        $id = if ($email.Scenario -eq 'exchange-tenant') { $fixture.Subscription } else { $fixture.Tenant }
        $connection = [pscustomobject]@{ ConnectionId=$fixture.Subscription; TenantID=$id; State='Connected'; ModulePrefix=''; TokenStatus='Active'; IsEopSession=$false }
        if ($email.Scenario -eq 'exchange-tenant-missing') { $connection.PSObject.Properties.Remove('TenantID') }
        if ($email.Scenario -eq 'exchange-disconnected') { $connection.State = 'Disconnected' }
        if ($email.Scenario -eq 'exchange-broken') { $connection.State = 'Broken' }
        if ($email.Scenario -eq 'exchange-prefixed') { $connection.ModulePrefix = 'Other' }
        $email.Connections = @($connection)
    }
    function Disconnect-ExchangeOnline {
        param($ConnectionId, $Confirm)
        Assert-Equal $ConnectionId $fixture.Subscription 'only owned Exchange connection is disconnected'
        $email.Disconnects++
        $email.Connections = @()
    }
    function Get-OrganizationConfig {
        $email.Lookups.Add('Exchange organization')
        $dehydrated = $email.Scenario -in @('organization-dehydrated', 'customization-failed', 'customization-pending', 'customization-status-missing', 'exchange-missing-customization') -and
            (!$email['CustomizationEnabled'] -or $email.Scenario -eq 'customization-pending')
        $organization = [pscustomobject]@{Name='Test organization without ExternalDirectoryOrganizationId';IsDehydrated=$dehydrated}
        if ($email.Scenario -eq 'organization-status-missing' -or ($email.Scenario -eq 'customization-status-missing' -and $email['CustomizationEnabled'])) {
            $organization.PSObject.Properties.Remove('IsDehydrated')
        }
        $organization
    }
    function Enable-OrganizationCustomization {
        [CmdletBinding(SupportsShouldProcess)]
        param()
        Assert-Equal $PSBoundParameters.ContainsKey('Confirm') $true 'explicit customization consent suppresses the underlying confirmation prompt'
        Assert-Equal $PSBoundParameters['Confirm'] $false 'customization command does not prompt a second time'
        $email.Writes.Add('customization')
        if ($email.Scenario -eq 'customization-failed') {
            Write-Error 'Mock: organization customization could not be enabled.' -ErrorAction ($PSBoundParameters['ErrorAction'] ?? [Management.Automation.ActionPreference]::Continue)
            return
        }
        $email.CustomizationEnabled = $true
    }
    function Get-AcceptedDomain {
        $email.Lookups.Add('Exchange accepted domains')
        [pscustomobject]@{DomainName='example.com'}
    }
    function Get-Recipient {
        param($Filter, $ResultSize)
        $email.Lookups.Add('Exchange recipients')
        if ($Filter -like 'EmailAddresses*') { if ($email.Mailbox) { $email.Mailbox }; return }
        if ($Filter -like 'ExternalDirectoryObjectId -ne*') { return $fixture.OtherMailbox }
        if ($Filter -eq "ExternalDirectoryObjectId -eq '$($fixture.MailboxId)'") { return $email.Mailbox }
        throw "Unexpected recipient filter: $Filter"
    }
    function Get-ServicePrincipal { if ($email.Principal) { [pscustomobject]@{ObjectId=$fixture.Principal;AppId=$fixture.Client} } }
    function Get-ManagementScope {
        [CmdletBinding()]
        param($Identity)
        if ($Identity) {
            $email.Lookups.Add('Exchange scope lookup')
            if ($email.Scenario -eq 'scope-read-failed') {
                Write-Error 'Mock: scope lookup failed.' -ErrorAction ($PSBoundParameters['ErrorAction'] ?? [Management.Automation.ActionPreference]::Continue)
                return
            }
            if ($email.Scenario -eq 'scope-not-visible') { return }
        }
        if ($email.Scope) { $email.Scope }
    }
    function Get-ManagementRoleAssignment { $email.Assignments }
    function New-Mailbox {
        [CmdletBinding()]
        param([switch]$Shared, $Name, $DisplayName, $Alias, $PrimarySmtpAddress)
        Assert-Equal $Shared $true 'new notification mailbox is shared'
        Assert-Equal $PrimarySmtpAddress $fixture.Sender 'exact primary sender'
        $email.Lookups.Add('Write mailbox')
        $email.Writes.Add('mailbox')
        if ($email.Scenario -eq 'mailbox-failed') {
            Write-Error 'Mock: mailbox creation failed after request.' -ErrorAction ($PSBoundParameters['ErrorAction'] ?? [Management.Automation.ActionPreference]::Continue)
            return
        }
        $email.Mailbox = $fixture.Mailbox
    }
    function New-ServicePrincipal {
        param($AppId, $ObjectId, $DisplayName)
        Assert-Equal $AppId $fixture.Client 'Exchange pointer uses actual signer client'
        Assert-Equal $ObjectId $fixture.Principal 'Exchange pointer uses actual signer object ID'
        $email.Writes.Add('pointer'); $email.Principal = $true
    }
    function New-ManagementScope {
        [CmdletBinding()]
        param($Name, $RecipientRestrictionFilter)
        Assert-Equal $RecipientRestrictionFilter "ExternalDirectoryObjectId -eq '$($fixture.MailboxId)'" 'scope uses exact immutable mailbox ID, not mutable address/attribute'
        $email.Writes.Add('scope')
        if ($email.Scenario -eq 'scope-failed') {
            Write-Error 'Mock: organization customization is required to create a scope.' -ErrorAction ($PSBoundParameters['ErrorAction'] ?? [Management.Automation.ActionPreference]::Continue)
            return
        }
        $email.Scope = [pscustomobject]@{Name=$Name;RecipientFilter=$RecipientRestrictionFilter;Exclusive=$false;RecipientRoot=$null}
    }
    function New-ManagementRoleAssignment {
        [CmdletBinding()]
        param($Name, $Role, $App, $CustomResourceScope)
        Assert-Equal $Role 'Application Mail.Send' 'Exchange grants only mail send'
        Assert-Equal $App $fixture.Principal 'Exchange role targets signer principal'
        Assert-Equal $CustomResourceScope $fixture.ScopeName 'Exchange role uses narrow scope'
        $email.Writes.Add('send-role')
        if ($email.Scenario -eq 'role-failed') {
            Write-Error 'Mock: organization customization is required to assign a role.' -ErrorAction ($PSBoundParameters['ErrorAction'] ?? [Management.Automation.ActionPreference]::Continue)
            return
        }
        $email.Assignments = @([pscustomobject]@{Name=$Name;Role=$Role;RoleAssigneeName=$App})
    }
    function Test-ServicePrincipalAuthorization {
        param($Identity, $Resource)
        $email.Lookups.Add('Exchange authorization')
        Assert-Equal $Identity $fixture.Principal 'authorization test uses signer'
        [pscustomobject]@{RoleName='Application Mail.Send';AllowedResourceScope=$fixture.ScopeName;ScopeType='CustomRecipientScope'
            InScope=($email.Scenario -eq 'negative-failed' -or ($Resource -eq $fixture.Sender -and $email.Scenario -ne 'authorization-failed'))}
    }
    function Read-Host {
        param($Prompt)
        $email.Prompts.Add($Prompt)
        $email.Lookups.Add("Prompt $Prompt")
        if ($email.Answers.Count) { return $email.Answers.Dequeue() }
        if ($Prompt -like 'Sender email address*') { return $fixture.Sender }
        if ($Prompt -like 'Approver email address*') { return $fixture.Approver }
        return 'NO'
    }
    function Start-Sleep { param($Seconds) Assert-Equal $Seconds 5 'directory propagation retry waits between reads'; $email.ReadWaits++ }

    foreach ($case in @('missing-module', 'old-module', 'missing-cli', 'missing-both', 'broken-module')) {
        $email.Scenario = $case
        $email.Prerequisites.Clear()
        $email.Lookups.Clear()
        if ($case -eq 'broken-module') {
            $failure = $null
            try { & $setup -WhatIf 6>$null 3>$null } catch { $failure = $_ }
            if (!$failure -or $failure.Exception.Message -ne 'Mock: ExchangeOnlineManagement could not be imported.') {
                throw 'An unexpected module import error must remain visible.'
            }
        } else {
            & $setup -WhatIf 6>$null 3>$null
            Assert-Equal $LASTEXITCODE 1 "$case exits unsuccessfully rather than throwing"
        }
        Assert-Equal @($email.Prerequisites | Where-Object { $_ -eq 'module ExchangeOnlineManagement' }).Count 1 "$case checks the required module even if CLI is missing"
        Assert-Equal $email.Lookups.Count 0 "$case fails before Azure/Graph/Exchange access"
        Assert-Equal $email.Prompts.Count 0 "$case fails before target/address/consent prompts"
        Assert-Equal $email.Writes.Count 0 "$case makes no changes"
    }
    & {
        $PSNativeCommandUseErrorActionPreference = $false
        function Invoke-EmailSetupProcess {
            param([string]$Command)
            # PowerShell's native redirection strips ANSI; capture the process streams directly.
            $startInfo = [Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
            foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-Command', $Command)) { $startInfo.ArgumentList.Add($argument) }
            $startInfo.RedirectStandardOutput = $true
            $startInfo.RedirectStandardError = $true
            $process = [Diagnostics.Process]::Start($startInfo)
            try {
                $stdoutTask = $process.StandardOutput.ReadToEndAsync()
                $stderrTask = $process.StandardError.ReadToEndAsync()
                $process.WaitForExit()
                return @{
                    ExitCode=$process.ExitCode
                    Stdout=$stdoutTask.GetAwaiter().GetResult()
                    Stderr=$stderrTask.GetAwaiter().GetResult()
                }
            } finally { $process.Dispose() }
        }
        $presentationRoot = Join-Path ([IO.Path]::GetTempPath()) "codesigning-email-errors-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $presentationRoot
        try {
            foreach ($view in @('ConciseView', 'NormalView')) {
                foreach ($case in @('missing-module', 'old-module', 'missing-cli', 'missing-both')) {
                    $command = @"
`$ErrorActionPreference = 'Stop'
`$ErrorView = '$view'
function Get-Command {
    param(`$Name)
    if ('$case' -notin @('missing-cli', 'missing-both')) { @{Name='az'} }
}
function Get-Module {
    param(`$Name, [switch]`$ListAvailable)
    if ('$case' -notin @('missing-module', 'missing-both')) { @{Version=[version]'3.4.0'} }
    if ('$case' -eq 'missing-cli') { @{Version=[version]'3.5.0'} }
}
function Import-Module { throw 'Unexpected module import before missing prerequisites were reported.' }
function az { throw 'Unexpected Azure access before missing prerequisites were reported.' }
function Read-Host { throw 'Unexpected prompt before missing prerequisites were reported.' }
& '$($setup.Replace("'", "''"))' -WhatIf
"@
                    $stdoutPath = Join-Path $presentationRoot 'stdout.log'
                    $stderrPath = Join-Path $presentationRoot 'stderr.log'
                    & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -Command $command 1>$stdoutPath 2>$stderrPath
                    Assert-Equal $LASTEXITCODE 1 "$case with $view returns failure to the calling process"
                    $expected = @(
                        if ($case -in @('missing-cli', 'missing-both')) { "Azure CLI missing.`nInstall Azure CLI and sign in with az login." }
                        if ($case -in @('missing-module', 'old-module', 'missing-both')) {
                            "Exchange PowerShell module missing or outdated.`nInstall-Module ExchangeOnlineManagement -MinimumVersion 3.5.0 -Scope CurrentUser"
                        }
                    ) -join "`n`n"
                    $stderr = Get-Content -LiteralPath $stderrPath -Raw
                    Assert-Equal (($stderr -replace '\r\n', "`n").Trim()) $expected "$case with $view reports only the readable error and installation command on stderr, without source or stack information"
                    $stdout = Get-Content -LiteralPath $stdoutPath -Raw
                    Assert-Equal ($stdout.Contains('missing')) $false "$case with $view does not report errors on stdout"
                }
                foreach ($case in @('missing-group', 'missing-group-auto', 'untagged-group', 'signer-missing')) {
                    $groupName = if ($case -like 'missing-group*') { 'xx' } else { 'RG-CodeSigning' }
                    $subscriptionArgument = if ($case -eq 'missing-group-auto') { '' } else { "-SubscriptionId '$subscription'" }
                    $location = if ($subscriptionArgument) { "subscription '$subscription'" } else { 'the signed-in enabled Azure Public Cloud subscriptions' }
                    $expected = if ($case -like 'missing-group*') {
                        "Resource group '$groupName' was not found in $location.`nCheck -ResourceGroupName and -SubscriptionId, then rerun setup.`nNo changes were made."
                    } else {
                        "Resource group '$groupName' was found in $location, but it does not contain a recognized code-signing installation.`nUse the resource group where this solution is installed (with its ownership tag and signer job).`nNo changes were made."
                    }
                    $command = @"
`$ErrorActionPreference = 'Stop'
`$ErrorView = '$view'
`$PSStyle.OutputRendering = 'Ansi'
`$testSuffix = '$testSuffix'
`$fixture = '$($fixture | ConvertTo-Json -Depth 10 -Compress)' | ConvertFrom-Json -AsHashtable
`$email = @{Scenario='$case';Base=''
    Lookups=[Collections.Generic.List[string]]::new();Prerequisites=[Collections.Generic.List[string]]::new()}
function Assert-Equal { ${function:Assert-Equal} }
function az { ${function:az} }
function Get-Command { ${function:Get-Command} }
function Get-Module { ${function:Get-Module} }
function Import-Module { ${function:Import-Module} }
function Get-ConnectionInformation { throw 'Unexpected Exchange access for a rejected resource group.' }
function Invoke-WebRequest { throw 'Unexpected Graph access for a rejected resource group.' }
function Read-Host { throw 'Unexpected prompt for a rejected resource group.' }
& '$($setup.Replace("'", "''"))' $subscriptionArgument -ResourceGroupName '$groupName'
`$exitCode = `$LASTEXITCODE
Assert-Equal @(`$email.Lookups | Where-Object { `$_ -match '^(rest|account get-access-token|Graph|Exchange)' }).Count 0 'rejected resource group stops before identity/Graph/Exchange access'
exit `$exitCode
"@
                    $result = Invoke-EmailSetupProcess $command
                    Assert-Equal $result.ExitCode 1 "$case with $view returns failure to the calling process"
                    Assert-Equal (($result.Stderr -replace '\r\n', "`n").Trim()) "$($PSStyle.Foreground.Red)$expected$($PSStyle.Reset)" "$case with $view reports the requested target and correction in red without source or stack information"
                    Assert-Equal ($result.Stdout.Contains('Partial objects/grants')) $false "$case does not warn about partial changes"
                }
                foreach ($case in @('fresh', 'organization-dehydrated', 'organization-status-missing', 'exchange-broken', 'exchange-prefixed', 'exchange-missing-commands')) {
                    $testSender = if ($case -eq 'fresh') { 'codesigner@cc.ru' } else { $sender }
                    $expected = switch ($case) {
                        'fresh' { "Sender address 'codesigner@cc.ru' is not valid for this Exchange tenant.`nDomain 'cc.ru' is not an accepted Exchange domain. Rerun setup with a sender in an accepted domain.`nNo mailbox or permission changes were made." }
                        'organization-dehydrated' { "Exchange cannot yet create the custom permissions needed to restrict this application to the sender mailbox in tenant '$tenant'.`nFor these settings, the tenant still uses Microsoft's shared default configuration (IsDehydrated=True). Enabling organization customization allows tenant-specific permission settings; it does not itself grant this application access or send email.`nRerun setup with -EnableOrganizationCustomization to explicitly authorize this one-time tenant-wide change, or ask your Exchange administrator to enable it separately. -Approve alone does not authorize it.`nNo mailbox or permission changes were made by this run." }
                        'organization-status-missing' { "Could not verify Exchange Online organization customization for tenant '$tenant': Get-OrganizationConfig did not return one organization with a Boolean IsDehydrated value.`nCheck Get-OrganizationConfig | Select-Object IsDehydrated and Exchange administrator permissions before rerunning setup. No mailbox or permission changes were made by this run." }
                        'exchange-missing-commands' { "Exchange Online is connected, but required setup commands are unavailable: Get-OrganizationConfig, Get-ManagementScope, Get-ManagementRoleAssignment.`nUse an account with active Exchange administration permissions (Organization Management or equivalent delegated Exchange RBAC permissions). If using PIM, activate the required role first. Azure subscription Owner/Contributor and -EnableOrganizationCustomization do not grant Exchange administration permissions.`nAfter activating or correcting permissions, reconnect in a new PowerShell window and rerun setup. Also ensure the connection was not restricted with Connect-ExchangeOnline -CommandName.`nNo mailbox or permission changes were made by this run." }
                    }
                    foreach ($openConnection in @($false, $true)) {
                        if ($case -in @('exchange-broken', 'exchange-prefixed')) {
                            $reason = if ($case -eq 'exchange-broken') {
                                "The existing Exchange Online connection is not usable (State: 'Broken'). An active token does not mean the connection is working."
                            } else {
                                "The existing Exchange Online connection uses the command prefix 'Other'. Setup requires the standard, unprefixed Exchange commands."
                            }
                            $recovery = if ($openConnection) {
                                'Close this PowerShell window and rerun setup in a new PowerShell window.'
                            } else {
                                "To reconnect in this window, first run:`n  Disconnect-ExchangeOnline -ConnectionId '$subscription' -Confirm:`$false`nThen rerun Setup-Email.ps1; it will ask you to sign in again. Alternatively, rerun setup in a new PowerShell window.`nThe existing connection was not disconnected automatically."
                            }
                            $expected = "$reason`n$recovery`nNo mailbox or permission changes were made."
                        }
                        $command = @"
`$ErrorActionPreference = 'Stop'
`$ErrorView = '$view'
`$testSuffix = '$testSuffix'
`$PSStyle.OutputRendering = 'Ansi'
`$fixture = '$($fixture | ConvertTo-Json -Depth 10 -Compress)' | ConvertFrom-Json -AsHashtable
`$email = @{Scenario='$case';Base='';Connections=@();Disconnects=0;Mailbox=`$null
    Lookups=[Collections.Generic.List[string]]::new();Prerequisites=[Collections.Generic.List[string]]::new()}
function Assert-Equal { ${function:Assert-Equal} }
function az { ${function:az} }
function Get-Command { ${function:Get-Command} }
function Get-Module { ${function:Get-Module} }
function Import-Module { ${function:Import-Module} }
function Get-ConnectionInformation { ${function:Get-ConnectionInformation} }
function Connect-ExchangeOnline { ${function:Connect-ExchangeOnline} }
function Disconnect-ExchangeOnline { ${function:Disconnect-ExchangeOnline} }
function Get-OrganizationConfig { ${function:Get-OrganizationConfig} }
function Get-AcceptedDomain { ${function:Get-AcceptedDomain} }
function Get-Recipient { ${function:Get-Recipient} }
function Get-ManagementScope { throw 'Unexpected scope read after failed validation.' }
function Get-ServicePrincipal { throw 'Unexpected principal read after failed validation.' }
function Get-ManagementRoleAssignment { throw 'Unexpected assignment read after failed validation.' }
function Test-ServicePrincipalAuthorization { throw 'Unexpected authorization check after failed validation.' }
function Enable-OrganizationCustomization { throw 'Organization customization must never be enabled automatically.' }
function Invoke-WebRequest { throw 'Unexpected Graph access after failed validation.' }
function Read-Host { throw 'Unexpected prompt after failed validation.' }
if (`$$(!$openConnection)) {
    Connect-ExchangeOnline -AzureADAuthorizationEndpointUri 'https://login.microsoftonline.com/$tenant' -ShowBanner:`$false
}
& '$($setup.Replace("'", "''"))' -SubscriptionId '$subscription' -SenderAddress '$testSender' -WhatIf
`$exitCode = `$LASTEXITCODE
Assert-Equal `$email.Disconnects $([int]$openConnection) 'failed validation closes only an owned connection'
Assert-Equal `$email.Connections.Count $([int](!$openConnection)) 'failed validation preserves a reused connection'
Assert-Equal @(`$email.Lookups | Where-Object { `$_ -match '^(rest|account get-access-token|Graph)' }).Count 0 'failed validation stops before signer identity or Graph access'
Assert-Equal @(`$email.Lookups | Where-Object { `$_ -eq 'Exchange recipients' }).Count $([int]($case -in @('organization-dehydrated', 'organization-status-missing'))) 'connection/capability/domain rejection precedes recipient and organization validation'
Assert-Equal @(`$email.Lookups | Where-Object { `$_ -eq 'Exchange accepted domains' }).Count $([int]($case -in @('fresh', 'organization-dehydrated', 'organization-status-missing'))) 'missing commands fail before the first Exchange query'
exit `$exitCode
"@
                        $result = Invoke-EmailSetupProcess $command
                        Assert-Equal $result.ExitCode 1 "$case validation with $view returns failure to the calling process"
                        Assert-Equal (($result.Stderr -replace '\r\n', "`n").Trim()) "$($PSStyle.Foreground.Red)$expected$($PSStyle.Reset)" "$case validation with $view explicitly renders the error in red on stderr without a property/source/stack error"
                        Assert-Equal ($result.Stdout.Contains('Partial objects/grants')) $false 'read-only validation failure does not warn about partial changes'
                    }
                }
            }
        } finally { Remove-Item -LiteralPath $presentationRoot -Recurse -Force }
    }
    $email.Scenario = 'fresh'
    & $setup -SubscriptionId $subscription -ResourceGroupName RG-CodeSigning -SenderAddress $sender -ApproverAddress $approver -WhatIf 6>$null
    Assert-Equal $email.Writes.Count 0 'explicit preview works without an organization ExternalDirectoryOrganizationId and makes no writes'
    Assert-Equal $email.Prompts.Count 0 'explicit addresses avoid all preview prompts'
    Assert-Equal $email.Publications 0 'WhatIf never publishes a setup record'
    $email.Scenario = 'profile-lag'
    $email.Answers.Enqueue('yes')
    & $setup -ResourceGroupName RG-CodeSigning -SenderAddress $sender -ApproverAddress $approver -Approve 6>$null
    Assert-Equal ($email.Prompts -join '|') 'Use the detected subscription and resource group? [y/N]' 'RG-only setup confirms the detected subscription even with Approve'
    Assert-Equal ($email.Writes -join ',') 'mailbox,pointer,scope,send-role,User.Read.All' 'full setup from RG only'
    Assert-Equal $email.ReadWaits 1 'delayed Graph listing retries the read without a duplicate permission grant'
    Assert-Equal $email.Publications 1 'successful setup publishes the verified preparation'
    foreach ($entry in @{
        CodeSigningEmailVersion='1';CodeSigningEmailSender=$sender;CodeSigningEmailClientId=$client
        CodeSigningEmailPrincipalId=$principal;CodeSigningEmailMailboxId=$mailboxId
    }.GetEnumerator()) {
        Assert-Equal $email.PreparationTags[$entry.Key] $entry.Value "setup record $($entry.Key)"
    }
    Assert-Equal ([DateTime]::Parse($email.PreparationTags.CodeSigningEmailVerifiedAt).ToUniversalTime() -gt [DateTime]::UtcNow.AddMinutes(-1)) $true 'setup record includes the verification time'
    $email.Scenario = 'fresh'
    Assert-Equal $email.Disconnects 2 'owned preview and setup Exchange connections closed'
    $email.Writes.Clear()
    $email.Mailbox.RecipientTypeDetails = 'UserMailbox'
    $email.Connections = @([pscustomobject]@{ConnectionId=$subscription;TenantID=$tenant;State='Connected';ModulePrefix=''})
    $instructions = & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $approver -Approve 6>&1 | Out-String
    Assert-Equal $email.Writes.Count 0 'repeat setup reuses mailbox/pointer/scope/role/profile grant'
    Assert-Equal $email.Disconnects 2 'existing same-tenant connection is preserved'
    Assert-Equal $email.Mailbox.RecipientTypeDetails 'UserMailbox' 'existing user mailbox is not converted'
    Assert-Equal ($instructions.Contains("Sender address: $sender")) $true 'completion gives sender for manual application configuration'
    Assert-Equal ($instructions.Contains("Approver email address: $approver")) $true 'completion gives approver for manual application configuration'
    Assert-Equal ($instructions.Contains('NOT been saved or activated')) $true 'completion explicitly states application remains unchanged'
    Assert-Equal ($instructions.Contains('read-only in the web UI')) $true 'completion explains script-owned sender'
    Assert-Equal $email.Publications 2 'repeat setup refreshes the proof without recreating mail objects or grants'
    foreach ($case in @('publication-failed', 'publication-mismatch')) {
        $email.Scenario = $case
        $failure = $null
        try { & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $approver -Approve 6>$null 3>$null } catch { $failure = $_ }
        if (!$failure -or $failure.Exception.Message -notmatch 'publishing the sender|publication was not confirmed') { throw "$case must not report successful setup." }
    }
    $email.Scenario = 'tagged-job'
    & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $approver -WhatIf 6>$null
    Assert-Equal $email.Writes.Count 0 'matching signer ownership tags remain supported'
    $email.Scenario = 'fresh'
    $email.Base = 'finance-signing'
    $email.Answers.Enqueue('Y')
    & $setup -SenderAddress $sender -ApproverAddress $approver -Approve 6>$null
    Assert-Equal $email.Writes.Count 0 'custom-base installation discovery preserves prior setup'
    $email.Prompts.Clear()
    $email.Answers.Enqueue('Yes')
    $email.Answers.Enqueue('@xx.com')
    $email.Answers.Enqueue('not an email')
    $email.Answers.Enqueue('codesigning@-example.com')
    $email.Answers.Enqueue(' CODESIGNING@example.com ')
    $email.Answers.Enqueue(' APPROVERS@example.com ')
    $email.Lookups.Clear()
    $preview = & $setup -WhatIf 3>&1 6>&1 | Out-String
    Assert-Equal $email.Answers.Count 0 'interactive preview consumes target confirmation and corrected email addresses'
    Assert-Equal (($preview -split '\r?\n')[0]) 'Automated-Code signer exchange online mail configuration. Exchange administrator privileges required' 'preview starts with the exact requested English administrator notice'
    Assert-Equal ($email.Prompts -join '|') 'Use the detected subscription and resource group? [y/N]|Sender email address (EXO sending mailbox)|Sender email address (EXO sending mailbox)|Sender email address (EXO sending mailbox)|Sender email address (EXO sending mailbox)|Approver email address (existing recipient or distribution list)' 'interactive preview confirms the target, immediately retries @xx.com and other invalid sender syntax, then asks for the approver'
    Assert-Equal ([regex]::Matches($preview, 'SenderAddress: Provide a single ASCII email address').Count) 3 'each invalid sender input has an explicit validation warning'
    $approverPromptIndex = $email.Lookups.IndexOf('Prompt Approver email address (existing recipient or distribution list)')
    $domainIndex = $email.Lookups.IndexOf('Exchange accepted domains')
    $recipientIndex = $email.Lookups.IndexOf('Exchange recipients')
    Assert-Equal ($domainIndex -ge 0 -and $domainIndex -lt $approverPromptIndex) $true 'sender domain is checked before the approver prompt'
    Assert-Equal ($recipientIndex -ge 0 -and $recipientIndex -lt $approverPromptIndex) $true 'sender primary address/type is checked before the approver prompt'
    Assert-Equal ($email.Lookups.LastIndexOf('Prompt Sender email address (EXO sending mailbox)') -lt $email.Lookups.IndexOf('Exchange connections')) $true 'all sender syntax corrections happen before Exchange authentication'
    Assert-Equal ($preview.Contains("Detected subscription: Test ($subscription).")) $true 'confirmation displays the subscription name and GUID'
    Assert-Equal ($preview.Contains('Detected resource group: RG-CodeSigning.')) $true 'confirmation displays the resource group'
    Assert-Equal ($preview.Contains("Sender: $sender")) $true 'sender is trimmed and normalized'
    Assert-Equal ($preview.Contains("Approver: $approver")) $true 'approver is trimmed and normalized'
    Assert-Equal @($email.Lookups | Where-Object { $_ -like '*/resourceGroups/RG-CodeSigning/providers/Microsoft.App/jobs/*' }).Count 1 'automatic discovery targets the exact signer'
    Assert-Equal @($email.Lookups | Where-Object { $_ -like 'resource list*--resource-group ME-*' }).Count 1 'tagged managed infrastructure is checked and excluded because it has no signer'
    Assert-Equal $email.Writes.Count 0 'fully interactive preview makes no changes'
    $existingConnections = $email.Connections
    foreach ($openConnection in @($false, $true)) {
        if ($openConnection) { $email.Connections = @() }
        $disconnectsBefore = $email.Disconnects
        $email.Prompts.Clear()
        $email.Lookups.Clear()
        $email.Answers.Enqueue('Yes')
        $email.Answers.Enqueue('codesigning@xx.com')
        & $setup -WhatIf 6>$null 3>$null
        Assert-Equal $LASTEXITCODE 1 'a syntactically valid sender in a foreign Exchange domain fails immediately'
        Assert-Equal ($email.Prompts -join '|') 'Use the detected subscription and resource group? [y/N]|Sender email address (EXO sending mailbox)' 'foreign sender domain prevents the approver prompt'
        Assert-Equal $email.Answers.Count 0 'foreign-domain test consumes only target confirmation and sender input'
        Assert-Equal @($email.Lookups | Where-Object { $_ -eq 'Exchange accepted domains' }).Count 1 'foreign sender domain is checked against Exchange'
        Assert-Equal @($email.Lookups | Where-Object { $_ -match '^(rest|account get-access-token|Graph)' }).Count 0 'foreign sender domain fails before signer identity or Graph access'
        Assert-Equal ($email.Disconnects - $disconnectsBefore) ([int]$openConnection) 'foreign sender domain closes only an Exchange connection opened by this run'
        Assert-Equal $email.Connections.Count ([int](!$openConnection)) 'foreign sender domain preserves only a pre-existing Exchange connection'
        Assert-Equal $email.Writes.Count 0 'foreign sender domain cannot create mailboxes or permissions'
    }
    foreach ($openConnection in @($false, $true)) {
        foreach ($case in @('exchange-tenant', 'exchange-tenant-missing', 'exchange-disconnected', 'exchange-broken', 'exchange-prefixed')) {
            $email.Scenario = $case
            Connect-ExchangeOnline -AzureADAuthorizationEndpointUri "https://login.microsoftonline.com/$tenant" -ShowBanner:$false
            if ($openConnection) { $email.Connections = @() }
            $disconnectsBefore = $email.Disconnects
            $email.Lookups.Clear()
            $failure = $null
            $warnings = @()
            try { & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $approver -WhatIf -WarningVariable warnings 6>$null 3>$null } catch { $failure = $_ }
            $expected = switch ($case) {
                'exchange-tenant' { "Exchange tenant '$subscription' differs from the Azure subscription tenant '$tenant'.*" }
                'exchange-tenant-missing' { 'Exchange connection does not report a TenantID.*' }
            }
            if ($case -in @('exchange-disconnected', 'exchange-broken', 'exchange-prefixed')) {
                if ($failure) { throw "Connection rejection must not expose a source/stack error: $failure" }
                Assert-Equal $LASTEXITCODE 1 "$case returns a failure exit code"
            } elseif (!$failure -or $failure.Exception.Message -notlike $expected) { throw "Expected an actionable connection error for ${case}: $failure" }
            Assert-Equal $warnings.Count 0 "$case does not warn about partial changes before any writes"
            Assert-Equal @($email.Lookups | Where-Object { $_ -match '^(Exchange accepted domains|Exchange recipients|rest|account get-access-token|Graph)' }).Count 0 "$case fails before sender/identity/Graph access"
            Assert-Equal ($email.Disconnects - $disconnectsBefore) ([int]$openConnection) "$case closes only a connection opened by this run"
            Assert-Equal $email.Writes.Count 0 "$case cannot create mailboxes or permissions"
        }
    }
    $email.Scenario = 'fresh'
    $email.Connections = $existingConnections
    foreach ($answer in @('', 'no', 'unexpected')) {
        $email.Prompts.Clear()
        $email.Lookups.Clear()
        $email.Answers.Enqueue($answer)
        $failure = $null
        try { & $setup -SenderAddress $sender -ApproverAddress $approver -Approve 6>$null 3>$null } catch { $failure = $_ }
        if (!$failure -or $failure.Exception.Message -notlike 'Detected Azure target was not approved*') { throw 'An unconfirmed automatic target must abort setup.' }
        Assert-Equal ($email.Prompts -join '|') 'Use the detected subscription and resource group? [y/N]' 'declining target confirmation asks for no other input'
        Assert-Equal @($email.Lookups | Where-Object { $_ -match '^(rest|account get-access-token|Graph|Exchange)' }).Count 0 'declined target accesses no signer identity, token, Graph or Exchange'
        Assert-Equal $email.Writes.Count 0 'declined target makes no changes'
    }
    $email.Scenario = 'ambiguous'
    $email.Prompts.Clear()
    $failure = $null
    try { & $setup -WhatIf 6>$null 3>$null } catch { $failure = $_ }
    if (!$failure -or $failure.Exception.Message -notlike 'Multiple installations found*') { throw 'Ambiguous interactive discovery must require explicit target parameters.' }
    Assert-Equal ($failure.Exception.Message.Contains("$subscription/RG-CodeSigning")) $true 'ambiguity reports the first actual installation'
    Assert-Equal ($failure.Exception.Message.Contains("$subscription/RG-Other")) $true 'ambiguity reports the second actual installation'
    Assert-Equal ($failure.Exception.Message.Contains('ME-')) $false 'ambiguity does not list managed infrastructure as an installation'
    Assert-Equal $email.Prompts.Count 0 'ambiguous discovery fails closed without an installation-selection prompt'
    $email.Scenario = 'fresh'
    Assert-Throws { & $setup -SubscriptionId $subscription 6>$null 3>$null } 'interactive addresses followed by declined consent'
    Assert-Equal $email.Writes.Count 0 'declined consent makes no changes'
    $email.Prompts.Clear()
    $failure = $null
    try { & $setup -SubscriptionId $subscription -SenderAddress $sender -Approve 6>$null 3>$null } catch { $failure = $_ }
    if (!$failure -or $failure.Exception.Message -ne 'ApproverAddress is required with -Approve.') { throw 'Unattended setup must require an explicit approver address.' }
    Assert-Equal $email.Prompts.Count 0 'unattended setup never prompts for missing addresses'
    Assert-Equal $email.Writes.Count 0 'missing approver makes no changes'
    $goodGrants = $email.Grants
    $cases = @{
        'ambiguous'='Multiple installations found*'
        'managed-only'='No installed code-signing resource group with the expected signer job found*'
        'signer-missing'='No installed code-signing resource group with the expected signer job found*'
        'discovery-failed'='Azure CLI failed: az resource list*'
        'wrong-identity'='Exactly one attached managed identity*'
        'job-tenant'='Signer AZURE_CLIENT_ID/ENTRA_TENANT_ID*'
        'foreign-job'='Signer job ownership or container configuration*'
        'foreign-owner'='Signer job ownership or container configuration*'
        'alias'='Sender must be the primary SMTP*'
        'foreign-scope'='Existing notification scope differs*'
        'extra-role'='Existing Exchange assignments conflict*'
        'authorization-failed'='Exchange authorization not confirmed*'
        'negative-failed'='Exchange authorization not confirmed*'
        'broad-paged'='Existing unscoped mail grant*'
        'foreign-page'='Unexpected Graph origin/path*'
    }
    foreach ($case in $cases.Keys) {
        $email.Scenario = $case
        $email.Grants = $goodGrants
        $email.Mailbox = $mailbox
        $email.Scope = [pscustomobject]@{Name=$scopeName;RecipientFilter="ExternalDirectoryObjectId -eq '$mailboxId'";Exclusive=$false;RecipientRoot=$null}
        $email.Assignments = @([pscustomobject]@{Name="CodeSigning-MailSend-$principal";Role='Application Mail.Send';RoleAssigneeName=$principal})
        switch ($case) {
            'alias' { $email.Mailbox = $otherMailbox }
            'foreign-scope' { $email.Scope.RecipientFilter = "RecipientTypeDetails -eq 'UserMailbox'" }
            'extra-role' { $email.Assignments += [pscustomobject]@{Name='another';Role='Application Mail.Send';RoleAssigneeName=$principal} }
            'broad-paged' { $email.Grants = @(@{resourceId=$graphId;appRoleId=$mailRole;principalId=$principal}) }
        }
        $failure = $null
        try { & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $approver -Approve 6>$null 3>$null } catch { $failure = $_ }
        if (!$failure -or $failure.Exception.Message -notlike $cases[$case]) {
            throw "Email setup case '$case' did not fail as expected: $($failure | Out-String)"
        }
        Assert-Equal $email.Writes.Count 0 "$case stops without permission/mailbox changes"
    }
    $email.Scenario = 'fresh'
    foreach ($invalid in @('@xx.com', 'Signer <codesigning@example.com>', "codesigning@example.com`nOther", 'test..name@example.com', 'test@localhost',
        'test@-example.com', 'test@example-.com', 'test@sub..example.com', ('a' * 65 + '@example.com'), ('test@' + 'a' * 64 + '.com'))) {
        $email.Lookups.Clear()
        $failure = $null
        try { & $setup -SubscriptionId $subscription -SenderAddress $invalid -ApproverAddress $approver -Approve 6>$null 3>$null } catch { $failure = $_ }
        if (!$failure -or $failure.Exception.Message -notlike 'SenderAddress: Provide a single ASCII email address*') { throw 'Invalid sender syntax must fail immediately.' }
        Assert-Equal @($email.Lookups | Where-Object { $_ -match '^(rest|account get-access-token|Graph|Exchange)' }).Count 0 'invalid sender syntax fails before identity and tenant access'
        Assert-Equal $email.Writes.Count 0 'invalid sender makes no changes'
        Assert-Throws { & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $invalid -Approve 6>$null 3>$null } 'invalid/unsafe approver'
        Assert-Equal $email.Writes.Count 0 'invalid approver makes no changes'
    }
    $email.Mailbox = $null
    $email.Scope = $null
    $email.Assignments = @()
    $email.Grants = $goodGrants
    foreach ($valid in @(('a' * 64 + '@example.com'), ('test@' + 'a' * 63 + '.com'))) {
        $failure = $null
        try { & $setup -SubscriptionId $subscription -SenderAddress $valid -ApproverAddress $approver -WhatIf 6>$null 3>$null } catch { $failure = $_ }
        if ($valid.EndsWith('@example.com')) {
            if ($failure) { throw $failure }
        } elseif ($failure -or $LASTEXITCODE -ne 1) {
            throw 'A 63-character DNS label must pass syntax validation and fail cleanly at Exchange domain validation.'
        }
        Assert-Equal $email.Writes.Count 0 'valid boundary sender preview/domain rejection makes no changes'
    }
    foreach ($case in @('exchange-missing-write', 'exchange-missing-customization')) {
        $email.Scenario = $case
        $email.CustomizationEnabled = $false
        $email.Connections = @()
        $email.Mailbox = $null
        $email.Scope = $null
        $email.Principal = $false
        $email.Assignments = @()
        $email.Grants = @()
        $email.Writes.Clear()
        $email.Prompts.Clear()
        $disconnectsBefore = $email.Disconnects
        $publicationsBefore = $email.Publications
        $warnings = @()
        & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $approver -EnableOrganizationCustomization -WarningVariable warnings 6>$null 3>$null
        Assert-Equal $LASTEXITCODE 1 "$case rejects missing write commands before consent and any write"
        Assert-Equal $email.Writes.Count 0 "$case does not leave partial changes"
        Assert-Equal $warnings.Count 0 "$case does not warn about nonexistent partial writes"
        Assert-Equal $email.Prompts.Count 0 "$case does not ask for consent to operations it cannot perform"
        Assert-Equal $email.Publications $publicationsBefore "$case does not publish an incomplete setup"
        Assert-Equal ($email.Disconnects - $disconnectsBefore) 1 "$case closes its owned connection"
        & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $approver -EnableOrganizationCustomization -WhatIf 6>$null 3>$null
        Assert-Equal $LASTEXITCODE 0 "$case preview succeeds without write commands"
        Assert-Equal $email.Writes.Count 0 "$case still allows a read-only preview without write commands"
        $email.Mailbox = $mailbox
        $email.Scope = [pscustomobject]@{Name=$scopeName;RecipientFilter="ExternalDirectoryObjectId -eq '$mailboxId'";Exclusive=$false;RecipientRoot=$null}
        $email.Principal = $true
        $email.Assignments = @([pscustomobject]@{Name="CodeSigning-MailSend-$principal";Role='Application Mail.Send';RoleAssigneeName=$principal})
        $email.Grants = $goodGrants
        $email.CustomizationEnabled = $true
        & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $approver -EnableOrganizationCustomization -Approve 6>$null 3>$null
        Assert-Equal $LASTEXITCODE 0 "$case idempotent setup succeeds without unused creation commands"
        Assert-Equal $email.Writes.Count 0 "$case can reuse compatible objects without unneeded creation commands"
        Assert-Equal $email.Publications ($publicationsBefore + 1) "$case publishes only after successful verification"
    }
    foreach ($case in @('mailbox-failed', 'scope-failed', 'scope-read-failed', 'scope-not-visible', 'role-failed')) {
        $email.Scenario = $case
        $email.Mailbox = $null
        $email.Scope = $null
        $email.Principal = $false
        $email.Assignments = @()
        $email.Grants = @()
        $email.Writes.Clear()
        $email.Lookups.Clear()
        $publicationsBefore = $email.Publications
        $expectedError = switch ($case) {
            'mailbox-failed' { 'Mock: mailbox creation failed after request.' }
            'scope-failed' { 'Mock: organization customization is required to create a scope.' }
            'scope-read-failed' { 'Mock: scope lookup failed.' }
            'scope-not-visible' { 'New Exchange permission scope is not visible yet. Review existing objects and allow replication before rerunning; no role assignment was attempted.' }
            'role-failed' { 'Mock: organization customization is required to assign a role.' }
        }
        $expectedWrites = switch ($case) {
            'mailbox-failed' { 'mailbox' }
            'role-failed' { 'mailbox,pointer,scope,send-role' }
            default { 'mailbox,pointer,scope' }
        }
        $failure = $null
        $warnings = @()
        try { & $setup -SubscriptionId $subscription -SenderAddress $sender -ApproverAddress $approver -Approve -WarningVariable warnings 6>$null 3>$null 2>$null } catch { $failure = $_ }
        if (!$failure -or $failure.Exception.Message -ne $expectedError) { throw "The original error must remain visible for ${case}: $failure" }
        Assert-Equal ($email.Writes -join ',') $expectedWrites "$case stops before any subsequent write, without retrying creation"
        Assert-Equal $email.Publications $publicationsBefore "$case never publishes an incomplete setup"
        Assert-Equal @($email.Lookups | Where-Object { $_ -eq 'Exchange authorization' }).Count 0 "$case does not proceed to misleading authorization checks"
        if ($case -eq 'scope-failed') {
            Assert-Equal @($email.Lookups | Where-Object { $_ -eq 'Exchange scope lookup' }).Count 0 'failed scope creation stops before looking up the nonexistent scope'
        }
        Assert-Equal $warnings.Count 1 'a failed write attempt still warns about possible partial changes'
        Assert-Equal ([string]$warnings[0]) 'Email setup did not complete. Partial objects/grants may remain; review them before rerunning.' 'write failure gives recovery guidance without asserting that changes exist'
    }
    foreach ($case in @('no-switch', 'preview', 'declined', 'enabled', 'already-enabled', 'failed', 'pending', 'missing-status')) {
        $email.Scenario = switch ($case) {
            'already-enabled' { 'fresh' }
            'failed' { 'customization-failed' }
            'pending' { 'customization-pending' }
            'missing-status' { 'customization-status-missing' }
            default { 'organization-dehydrated' }
        }
        $email.CustomizationEnabled = $false
        $email.Mailbox = $null
        $email.Scope = $null
        $email.Principal = $false
        $email.Assignments = @()
        $email.Grants = @()
        $email.Writes.Clear()
        $email.Lookups.Clear()
        $email.Prompts.Clear()
        $setupParameters = @{
            SubscriptionId=$subscription;SenderAddress=$sender;ApproverAddress=$approver
            EnableOrganizationCustomization=$true;Approve=$true;Confirm=$false;WarningVariable='warnings'
        }
        if ($case -eq 'no-switch') { $setupParameters.Remove('EnableOrganizationCustomization') }
        if ($case -in @('preview', 'declined')) { $setupParameters.Remove('Approve') }
        if ($case -eq 'preview') { $setupParameters.WhatIf = $true }
        $failure = $null
        $warnings = @()
        try { $output = & $setup @setupParameters 6>&1 3>$null 2>$null | Out-String } catch { $failure = $_ }
        switch ($case) {
            'declined' {
                if (!$failure -or $failure.Exception.Message -ne 'Email setup not approved.') { throw 'Declined EMAIL consent must stop before organization customization.' }
            }
            'failed' {
                if (!$failure -or $failure.Exception.Message -ne 'Mock: organization customization could not be enabled.') { throw 'The original customization command error must remain visible.' }
                Assert-Equal ([string]$warnings[0]) 'Exchange organization customization may have changed. Check IsDehydrated before retrying; no mailbox or permission writes were attempted.' 'customization failure gives relevant recovery guidance'
            }
            default {
                if ($failure) { throw $failure }
                if ($case -in @('no-switch', 'pending', 'missing-status')) { Assert-Equal $LASTEXITCODE 1 "$case rejects missing consent or unverified activation" }
            }
        }
        $expectedWrites = switch ($case) {
            'enabled' { 'customization,mailbox,pointer,scope,send-role,User.Read.All' }
            'already-enabled' { 'mailbox,pointer,scope,send-role,User.Read.All' }
            { $_ -in @('failed', 'pending', 'missing-status') } { 'customization' }
            default { '' }
        }
        Assert-Equal ($email.Writes -join ',') $expectedWrites "$case enables only with consent and never retries activation or writes permissions before verification"
        $expectedReads = if ($case -in @('enabled', 'pending', 'missing-status')) { 2 } else { 1 }
        Assert-Equal @($email.Lookups | Where-Object { $_ -eq 'Exchange organization' }).Count $expectedReads "$case validates status and rechecks after activation"
        if ($case -eq 'enabled') {
            Assert-Equal ($email.Lookups.LastIndexOf('Exchange organization') -lt $email.Lookups.IndexOf('Write mailbox')) $true 'activation is verified before the first mailbox write'
        }
        if ($case -eq 'preview') {
            Assert-Equal ($output.Contains('Also explicitly requested: enable custom Exchange permission settings')) $true 'WhatIf describes the requested tenant-wide change'
        }
        if ($case -ne 'declined') { Assert-Equal $email.Prompts.Count 0 "$case does not introduce another confirmation prompt" }
        Assert-Equal $warnings.Count ([int]($case -eq 'failed')) "$case reports only the relevant customization warning"
    }
}
Write-Host 'PASS: email setup startup prerequisites, discovered-target confirmation, immediate address validation, scoped identity/consent, idempotency, preview, tenant/isolation guards and authorization verification.'
. (Join-Path $root 'scripts\Installation-Package.ps1')
if (Test-Path -LiteralPath (Join-Path $root 'dist\src\version.js')) {
    # Package mode validates its own artifacts, independently of an adjacent source checkout.
    $packageFolder = ".package-test-$([guid]::NewGuid().ToString('N'))"
    $package = Join-Path $root $packageFolder
    try {
        & node (Join-Path $root 'scripts\build-package.mjs') --skip-build --out $packageFolder | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'build-package.mjs failed.' }
        Assert-Equal (Test-InstallationPackage $package) $true 'package mode detected'
        Assert-Equal (Test-InstallationPackage $root) $false 'repository is not a package'
        $manifest = Assert-InstallationPackage $package
        Assert-Equal (Test-Path -LiteralPath (Join-Path $package 'scripts\Azure-ResourceNames.ps1')) $true 'standalone package includes shared naming helper'
        Assert-Equal (Get-ApplicationVersion $package) $manifest.version 'compiled version read without Node'
        $manifestPath = Join-Path $package 'package-manifest.json'
        $originalManifest = Get-Content -LiteralPath $manifestPath -Raw
        $compiledPath = Join-Path $package 'dist\src\version.js'
        $originalCompiled = [IO.File]::ReadAllBytes($compiledPath)
        foreach ($version in @('1.0.2026120401-dev', '1.0.2026120401-feature-worker-ui')) {
            [IO.File]::WriteAllText($compiledPath, "export const applicationVersion = `"$version`";")
            $manifest.version = $version
            $manifest.files['dist/src/version.js'] = (Get-FileHash -LiteralPath $compiledPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath
            Assert-Equal (Assert-InstallationPackage $package).version $version 'branch package version validates without Node'
        }
        foreach ($bad in @('1.0.2026120401-feature/ui', '1.0.2026120401-', '1.0.2026120401-$(command)', ('1.0.2026120401-' + ('a' * 128)))) {
            $manifest.version = $bad
            $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath
            Assert-Throws { Assert-InstallationPackage $package } 'unsafe or overlong branch version rejected'
        }
        [IO.File]::WriteAllBytes($compiledPath, $originalCompiled)
        $manifest = $originalManifest | ConvertFrom-Json -AsHashtable
        $manifest.version = '0.0.2000010101'
        $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath
        Assert-Throws { Assert-InstallationPackage $package } 'manifest version must match compiled application'
        Set-Content -LiteralPath $manifestPath -Value $originalManifest
        $manifest = $originalManifest | ConvertFrom-Json -AsHashtable
        $manifest.files.Remove('artifacts/web.zip')
        $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath
        Assert-Throws { Assert-InstallationPackage $package } 'web ZIP must be integrity-protected by the manifest'
        Set-Content -LiteralPath $manifestPath -Value $originalManifest
        $archive = Join-Path $package 'artifacts\web.zip'
        $originalArchive = [IO.File]::ReadAllBytes($archive)
        [IO.File]::WriteAllBytes($archive, [byte[]]@(1, 2, 3))
        Assert-Throws { Assert-InstallationPackage $package } 'changed web ZIP rejected'
        [IO.File]::WriteAllBytes($archive, $originalArchive)
        Remove-Item -LiteralPath $archive
        Assert-Throws { Assert-InstallationPackage $package } 'missing web ZIP rejected'
        [IO.File]::WriteAllBytes($archive, $originalArchive)
        Add-Content -LiteralPath (Join-Path $package 'infra\main.bicep') -Value '// tampered'
        Assert-Throws { Assert-InstallationPackage $package } 'changed package file rejected'
        Remove-Item -LiteralPath (Join-Path $package 'infra\main.bicep')
        Assert-Throws { Assert-InstallationPackage $package } 'missing package file rejected'
    } finally { Remove-Item -LiteralPath $package -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host 'PASS: installation package verification, compiled version and web artifact integrity.'
}
$websiteAuth = Get-Content -Raw -LiteralPath (Join-Path $root 'infra\website-auth.bicep')
Assert-Equal ($websiteAuth.Contains("'response_type=code id_token'")) $true 'Easy Auth callback requires the hybrid ID token'
$mainTemplate = Get-Content -Raw -LiteralPath (Join-Path $root 'infra\main.bicep')
Assert-Equal ($mainTemplate.Contains("'acdd72a7-3385-48ef-bd42-f606fba81ae7'")) $true 'app gets Reader for RG administration checks'
Assert-Equal ($mainTemplate.Contains("guid(resourceGroup().id, app.id, rgReader)")) $true 'Reader assignment stays at solution RG scope'
foreach ($setting in @('SITE_TITLE', 'AZURE_SUBSCRIPTION_ID', 'AZURE_RESOURCE_GROUP')) {
    Assert-Equal ($mainTemplate.Contains("name: '$setting'")) $true "required website/admin setting $setting"
}
$analysisTemplate = Get-Content -Raw -LiteralPath (Join-Path $root 'infra\analysis.bicep')
$signingTemplate = Get-Content -Raw -LiteralPath (Join-Path $root 'infra\signing.bicep')
Assert-Equal ($signingTemplate.Contains("{ name: 'SIGNING_ENABLED', value: enableSigning ? 'true' : 'false' }")) $true 'signer receives case-sensitive lowercase boolean strings, not ARM string(bool)'
foreach ($resourceName in @('smtpWebWrite', 'smtpSignerRead')) {
    $assignment = [regex]::Match($signingTemplate, "(?s)resource $resourceName '[^']+' = \{.*?(?=\r?\nresource |\r?\noutput )").Value
    Assert-Equal ($assignment.Contains('scope: smtpSecret')) $true "$resourceName stays at the single SMTP-secret scope"
    Assert-Equal ($assignment.Contains('scope: vault')) $false "$resourceName must never grant vault-wide secret access"
}
$remoteSignRole = [regex]::Match($signingTemplate, "(?s)resource signingRole '[^']+' = \{.*?(?=\r?\nresource )").Value
Assert-Equal ($remoteSignRole.Contains('/secrets/')) $false 'remote signing role still excludes certificate-secret/private-key reads'
Assert-Equal ($signingTemplate -match "resource smtpSecret '[^']+' = \{") $true 'SMTP RBAC binds to an explicitly provisioned secret, not an undocumented nonexistent-secret scope'
$adminTemplate = Get-Content -Raw -LiteralPath (Join-Path $root 'infra\administration.bicep')
foreach ($required in @("sku: 'standard'", 'enableRbacAuthorization: true', 'enablePurgeProtection: true',
    'enableVaultForDeployment: false', 'enableVaultForTemplateDeployment: false', 'enableVaultForDiskEncryption: false',
    "defaultEncryptionScope: '`$account-encryption-key'", 'denyEncryptionScopeOverride: false', "resolutionPolicy: 'Default'",
    'softDeleteRetentionInDays: 90', "publicNetworkAccess: 'Disabled'", "bypass: 'None'", "name: 'configuration'")) {
    Assert-Equal ($adminTemplate.Contains($required)) $true "private protected administration: $required"
}
foreach ($forbidden in @('/secrets/', '/keys/', '/purge/', '/backup/', '/sign/')) {
    Assert-Equal ($adminTemplate.Contains($forbidden)) $false "certificate role excludes $forbidden"
}
Assert-Equal ($analysisTemplate.Contains("'configuration'")) $false 'worker never receives configuration permissions'
Assert-Equal ($adminTemplate.Contains('principalId: appIdentityPrincipalId')) $true 'configuration/vault roles assigned only to app identity'
Assert-Equal ($analysisTemplate -match "resource queueService '[^']+' existing =") $true 'preserve existing queue-service logging/settings during worker installation'
Assert-Equal ($analysisTemplate.Contains("'5e0bd9bd-7b93-4f28-af87-19fc36ad61bd'")) $true 'worker receives scoped OpenAI User, not broader Foundry admin'
Assert-Equal ($analysisTemplate.Contains('scope: foundry')) $true 'worker AI role is scoped to the existing Foundry account'
foreach ($setting in @('FOUNDRY_ENDPOINT', 'FOUNDRY_DEPLOYMENT', 'FOUNDRY_MAX_CODE_CHARACTERS')) {
    Assert-Equal ($analysisTemplate.Contains("name: '$setting'")) $true "required worker Foundry setting $setting"
}

$installerAst = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'scripts\install-codesigning.ps1'), [ref]$null, [ref]$null)
$selectionFunction = $installerAst.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Select-InstallationModel'
}, $false)
. ([scriptblock]::Create($selectionFunction.Extent.Text))
$model = @{
    kind = 'AIServices'; skuName = 'S0'
    model = @{
        format = 'OpenAI'; name = 'suitable'; version = '1'; lifecycleStatus = 'GenerallyAvailable'
        capabilities = @{ chatCompletion = 'true'; jsonSchemaResponse = 'true' }
        skus = @(@{ name = 'DataZoneStandard'; usageName = 'quota'; capacity = @{ default = 10; minimum = 5; maximum = 100; step = 5 } })
    }
}
$quota = @(@{ name = @{ value = 'quota' }; limit = 20; currentValue = 10 })
foreach ($reason in @('no-schema', 'no-chat', 'deprecated', 'expired-sku', 'no-quota', 'invalid-capacity', 'null-capabilities', 'missing-skus', 'null-capacity')) {
    $unsuitable = ($model | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable)
    switch ($reason) {
        'no-schema' { $unsuitable.model.capabilities.Remove('jsonSchemaResponse') }
        'no-chat' { $unsuitable.model.capabilities.Remove('chatCompletion') }
        'deprecated' { $unsuitable.model.lifecycleStatus = 'Deprecated' }
        'expired-sku' { $unsuitable.model.skus[0].deprecationDate = '2000-01-01T00:00:00Z' }
        'no-quota' { $unsuitable.model.skus[0].usageName = 'missing-quota' }
        'invalid-capacity' { $unsuitable.model.skus[0].capacity.default = 7 }
        'null-capabilities' { $unsuitable.model.capabilities = $null }
        'missing-skus' { $unsuitable.model.Remove('skus') }
        'null-capacity' { $unsuitable.model.skus[0].capacity = $null }
    }
    $unsuitable.model.name = $reason
    $selected = Select-InstallationModel -Available @($unsuitable, $model) -Usages $quota -Existing @()
    Assert-Equal $selected.Name 'suitable' "automatic selection skips $reason"
    Assert-Throws { Select-InstallationModel -Available @($unsuitable) -Usages $quota -Existing @() } "no suitable candidate: $reason"
}
$later = ($model | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable)
$later.model.name = 'later'
Assert-Equal (Select-InstallationModel -Available @($model, $later) -Usages $quota -Existing @()).Name 'suitable' 'first suitable catalog entry wins'
$nonstandardCapacity = ($model | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable)
$nonstandardCapacity.model.skus[0].capacity.default = 5
Assert-Equal (Select-InstallationModel -Available @($nonstandardCapacity) -Usages $quota -Existing @()).Capacity 5 'Azure default capacity is not hardcoded'
$exhaustedQuota = @(@{ name = @{ value = 'quota' }; limit = 20; currentValue = 20 })
Assert-Throws { Select-InstallationModel -Available @($model) -Usages $exhaustedQuota -Existing @() } 'exhausted quota rejected'
$existing = @(@{ properties = @{ model = @{ name = 'later'; version = '1' } }; sku = @{ name = 'DataZoneStandard'; capacity = 20 } })
$preserved = Select-InstallationModel -Available @($model, $later) -Usages $quota -Existing $existing
Assert-Equal $preserved.Name 'later' 'existing model retained instead of first candidate'
Assert-Equal $preserved.Capacity 20 'existing capacity retained with quota credit'
Assert-Throws { Select-InstallationModel -Available @($model) -Usages $quota -Existing $existing } 'unavailable existing model is never replaced'
Write-Host 'PASS: automatic model eligibility, quota, catalog order and existing deployment preservation.'

$nameFactory = ${function:Get-AzureResourceNames}
$state = [pscustomobject]@{
    Scenario = 'ok'; Calls = [System.Collections.Generic.List[string]]::new()
    NpmCalls = [System.Collections.Generic.List[string]]::new()
    ArchiveChecked = $false
    GateOpen = $false
    RedirectMode = $null
    ReadinessChecked = $false
    ContextChecked = $false
    WorkerExecutionStatus = 'Succeeded'
    WorkerDigest = 'sha256:' + ('a' * 64)
    ExistingGroup = $false
    SavedBaseName = $null
    PreviewBaseName = $null
    PromptAnswers = [System.Collections.Generic.Queue[string]]::new()
    PromptCount = 0
    ExtraUpdateApp = $false
    DeployedArchive = $null
    JobImages = @{}
    JobTags = @{}
}
Set-Item -Path Function:az -Value ({
    $arguments = @($args)
    $state.Calls.Add($arguments -join ' ')
    $global:LASTEXITCODE = 0
    $parameterIndex = [array]::IndexOf($arguments, '--url-parameters')
    if ($parameterIndex -ge 0) {
        $urlIndex = [array]::IndexOf($arguments, '--url')
        $parameterFile = ([string]$arguments[$parameterIndex + 1]).Substring(1)
        if ($urlIndex -lt 0 -or -not (Test-Path -LiteralPath $parameterFile)) { throw 'Mock: --url-parameters ohne --url oder Datei.' }
        $parameters = Get-Content -LiteralPath $parameterFile -Raw | ConvertFrom-Json -AsHashtable
        $query = @($parameters.GetEnumerator() | ForEach-Object { "$($_.Key)=$([uri]::EscapeDataString([string]$_.Value))" }) -join '&'
        if ($query -match '[^\x21-\x7e]') { throw 'Mock: unkodierte Query-Werte.' }
        $arguments = @($arguments[0..($parameterIndex - 1)]) + @($arguments | Select-Object -Skip ($parameterIndex + 2))
        $arguments[$urlIndex + 1] = "$($arguments[$urlIndex + 1])?$query"
    } elseif (@($arguments | Where-Object { $_ -match '[&|<>^]' -and $_ -notmatch '\s' }).Count -gt 0) {
        throw 'Mock: unquotiertes cmd.exe-Metazeichen in Azure-CLI-Argument (az.cmd unter Windows).'
    }
    $joined = $arguments -join ' '
    if ($joined -match 'cloud show') { return '{"name":"AzureCloud"}' }
    if ($joined -match 'account show') {
        return '{"id":"44444444-4444-4444-8444-444444444444","name":"Test","state":"Enabled","tenantId":"11111111-1111-4111-8111-111111111111"}'
    }
    if ($state.Scenario -eq 'update') {
        if ($joined -match '^account get-access-token') { return '"synthetic"' }
        if ($joined -match '^webapp deploy') {
            $state.DeployedArchive = $arguments[[array]::IndexOf($arguments, '--src-path') + 1]
            return '{"status":"success"}'
        }
        if ($joined -match '^group show') {
            $tags = if ($null -ne $state.SavedBaseName) { @{ CodeSigningBaseName = $state.SavedBaseName } } else { @{} }
            return (@{ tags = $tags } | ConvertTo-Json -Compress)
        }
        if ($joined -match '^resource list') {
            $suffix = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('44444444-4444-4444-8444-444444444444|rd-codesigning'))).ToLowerInvariant().Substring(0, 12)
            $names = & $nameFactory -Suffix $suffix -BaseName $state.SavedBaseName
            $resources = @(
                @{ type = 'Microsoft.Web/sites'; name = $names.App }
                @{ type = 'Microsoft.ContainerRegistry/registries'; name = $names.Registry }
                @{ type = 'Microsoft.App/jobs'; name = $names.AnalysisJob }
                @{ type = 'Microsoft.App/jobs'; name = $names.SigningJob }
            )
            if ($state.ExtraUpdateApp) { $resources += @{ type = 'Microsoft.Web/sites'; name = 'app-cs-other' } }
            return ($resources | ConvertTo-Json -Compress)
        }
        if ($joined -match '^containerapp job show') { return '"old-image"' }
    }
    if ($joined -match '/permissions\?') {
        if ($state.Scenario -eq 'permission') { return '{"value":[{"actions":["Microsoft.Resources/*"],"notActions":[]}]}' }
        if ($state.Scenario -eq 'worker-permission') { return '{"value":[{"actions":["Microsoft.Network/virtualNetworks/read","Microsoft.Resources/subscriptions/resourceGroups/write","Microsoft.Authorization/roleAssignments/write"],"notActions":[]}]}' }
        return '{"value":[{"actions":["*"],"notActions":[]}]}'
    }
    if ($joined -match '/resourcegroups\?') {
        if ($state.ExistingGroup) {
            $subscription = '44444444-4444-4444-8444-444444444444'
            $suffix = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$subscription|rd-codesigning"))).ToLowerInvariant().Substring(0, 12)
            $tags = @{ CodeSigningOwner = "codesigning-$suffix" }
            if ($null -ne $state.SavedBaseName) { $tags.CodeSigningBaseName = $state.SavedBaseName }
            return (@{ value = @(@{ id = "/subscriptions/$subscription/resourceGroups/RD-CodeSigning"; location = 'germanywestcentral'; tags = $tags }) } | ConvertTo-Json -Depth 5 -Compress)
        }
        return '{"value":[]}'
    }
    if ($joined -match '/resources\?') {
        if ($state.Scenario -eq 'preserve-groups') {
            $suffix = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('44444444-4444-4444-8444-444444444444|rd-codesigning'))).ToLowerInvariant().Substring(0, 12)
            return (@{ value = @(@{ type = 'Microsoft.Web/sites'; name = "app-cs-$suffix"; tags = @{ CodeSigningOwner = "codesigning-$suffix" } }) } | ConvertTo-Json -Depth 6 -Compress)
        }
        return '{"value":[]}'
    }
    if ($state.Scenario -eq 'preserve-groups' -and $joined -match '^webapp config appsettings list') {
        return '[{"name":"ENTRA_REQUESTOR_GROUP_ID","value":"44444444-4444-4444-8444-444444444444"},{"name":"ENTRA_APPROVER_GROUP_ID","value":"55555555-5555-4555-8555-555555555555"},{"name":"ENTRA_AUDITOR_GROUP_ID","value":"66666666-6666-4666-8666-666666666666"}]'
    }
    if ($joined -match '/virtualNetworks\?') {
        if ($state.Scenario -eq 'collision') {
            return '{"value":[{"id":"other","properties":{"addressSpace":{"addressPrefixes":["172.16.0.0/16"]}}}]}'
        }
        if ($state.Scenario -in @('worker-vnet', 'worker-vnet-mismatch')) {
            $subscription = '44444444-4444-4444-8444-444444444444'
            $suffix = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$subscription|rd-codesigning"))).ToLowerInvariant().Substring(0, 12)
            $prefix = if ($state.Scenario -eq 'worker-vnet-mismatch') { '172.16.0.160/27' } else { '172.16.0.128/27' }
            return (@{ value = @(@{
                id = "/subscriptions/$subscription/resourceGroups/RD-CodeSigning/providers/Microsoft.Network/virtualNetworks/vnet-cs-$suffix"
                tags = @{ CodeSigningOwner = "codesigning-$suffix" }
                properties = @{
                    addressSpace = @{ addressPrefixes = @('172.16.0.0/24') }
                    subnets = @(
                        @{ name = 'snet-app'; properties = @{ addressPrefix = '172.16.0.0/26'; delegations = @(@{ properties = @{ serviceName = 'Microsoft.Web/serverFarms' } }) } }
                        @{ name = 'snet-private-endpoints'; properties = @{ addressPrefix = '172.16.0.64/26' } }
                        @{ name = 'snet-analysis'; properties = @{ addressPrefix = $prefix; delegations = @(@{ properties = @{ serviceName = 'Microsoft.App/environments' } }) } }
                    )
                }
            }) } | ConvertTo-Json -Depth 15 -Compress)
        }
        return '{"value":[]}'
    }
    if ($joined -match 'webapp list-runtimes') { return '[{"config":"NODE|24-lts","runtime":"Node","support":"Active"}]' }
    if ($joined -match 'provider show') { return '{"registrationState":"Registered"}' }
    if ($joined -match '/models\?') {
        return '{"value":[{"kind":"OpenAI","skuName":"S0","model":{"format":"OpenAI","name":"test-model","version":"test-version","skus":[]}},{"kind":"AIServices","skuName":"S0","model":{"format":"OpenAI","name":"test-model","version":"test-version","lifecycleStatus":"GenerallyAvailable","capabilities":{"chatCompletion":"true","jsonSchemaResponse":"true"},"skus":[{"name":"Standard","usageName":"test-quota","capacity":{"default":10,"maximum":100}},{"name":"DataZoneStandard","usageName":"test-dz-quota","capacity":{"default":10,"maximum":100}}]}}]}'
    }
    if ($joined -match '/usages\?') { return '{"value":[{"name":{"value":"test-quota"},"limit":0,"currentValue":0},{"name":{"value":"test-dz-quota"},"limit":100,"currentValue":0}]}' }
    if ($joined -match 'https://graph.microsoft.com/v1.0/groups\?') {
        if ($state.Scenario -eq 'missing-group') { return '{"value":[]}' }
        if ($joined -match 'next=test') { return '{"value":[{"id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","displayName":"CodeSigning-Requestor","securityEnabled":true,"visibility":null}]}' }
        $id = if ($joined -match 'Requestor') { '44444444-4444-4444-8444-444444444444' }
            elseif ($joined -match 'Approver') { '55555555-5555-4555-8555-555555555555' }
            else { '66666666-6666-4666-8666-666666666666' }
        $next = if ($state.Scenario -eq 'group-pagination' -and $joined -match 'Requestor') { ',"@odata.nextLink":"https://graph.microsoft.com/v1.0/groups?next=test"' } else { '' }
        return "{`"value`":[{`"id`":`"$id`",`"displayName`":`"SelectedGroup`",`"securityEnabled`":true,`"visibility`":null}]$next}"
    }
    if ($joined -match 'https://graph.microsoft.com/v1.0/servicePrincipals\?') {
        return '{"value":[{"id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","appRoles":[{"id":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","value":"GroupMember.ReadBasic.All","isEnabled":true,"allowedMemberTypes":["Application"]},{"id":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","value":"Group.ReadBasic.All","isEnabled":true,"allowedMemberTypes":["Application"]}]}]}'
    }
    if ($joined -match 'authenticationMethodConfigurations/MicrosoftAuthenticator') {
        return '{"state":"enabled","includeTargets":[{"id":"all_users","authenticationMode":"any"}]}'
    }
    if ($joined -match '^bicep build') {
        $index = [array]::IndexOf($arguments, '--outfile')
        '{"resources":[]}' | Set-Content -LiteralPath $arguments[$index + 1] -WhatIf:$false
        return
    }
    if ($joined -match '^deployment sub what-if') {
        $parameterIndex = [array]::IndexOf($arguments, '--parameters')
        $preview = (Get-Content -Raw -LiteralPath $arguments[$parameterIndex + 1].TrimStart('@') | ConvertFrom-Json).parameters
        $state.PreviewBaseName = $preview.resourceBaseName.value
        $expectedGroups = if ($state.Scenario -eq 'preserve-groups') {
            @('44444444-4444-4444-8444-444444444444', '55555555-5555-4555-8555-555555555555', '66666666-6666-4666-8666-666666666666')
        } else { @('', '', '') }
        $actualGroups = @($preview.requestorGroupId.value, $preview.approverGroupId.value, $preview.auditorGroupId.value)
        if (($actualGroups -join '|') -cne ($expectedGroups -join '|')) { throw 'Installer must preserve existing groups or start without groups.' }
        if ($preview.modelName.value -ne 'test-model' -or $preview.modelVersion.value -ne 'test-version' -or
            $preview.modelSku.value -ne 'DataZoneStandard' -or $preview.modelCapacity.value -ne 10 -or
            $preview.enablePowerShellAnalysis.value -ne $true -or $preview.enableAdministration.value -ne $true) {
            throw 'Installer must select a suitable model and always enable analysis and administration.'
        }
        return 'Mock ARM preview: no deployment.'
    }
    if ($state.Scenario -eq 'install') {
        if ($joined -match '^resource list .*--resource-type Microsoft.App/jobs') { return '[]' }
        if ($joined -match '^containerapp job show') {
            $job = $arguments[[array]::IndexOf($arguments, '--name') + 1]
            return @{ id="/subscriptions/44444444-4444-4444-8444-444444444444/resourceGroups/RD-CodeSigning/providers/Microsoft.App/jobs/$job"
                tags=$state.JobTags[$job]; properties=@{ provisioningState='Succeeded'
                    template=@{ containers=@(@{ image=$state.JobImages[$job] }) } } } | ConvertTo-Json -Depth 10 -Compress
        }
        if ($joined -match '^rest --method patch --url https://management.azure.com.*/jobs/([^?]+)\?') {
            $job = $Matches[1]
            $bodyPath = $arguments[[array]::IndexOf($arguments, '--body') + 1].TrimStart('@')
            $state.JobTags[$job] = (Get-Content -LiteralPath $bodyPath -Raw | ConvertFrom-Json -AsHashtable).tags
            return '{}'
        }
        if ($joined -match 'appRoleAssignments' -and $joined -match '--method get') { return '{"value":[]}' }
        if ($joined -match 'appRoleAssignments' -and $joined -match '--method post') {
            $bodyIndex = [array]::IndexOf($arguments, '--body')
            $body = Get-Content -Raw -LiteralPath $arguments[$bodyIndex + 1].TrimStart('@') | ConvertFrom-Json
            if ($body.principalId -ne 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' -or
                $body.resourceId -ne 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' -or
                $body.appRoleId -notin @('cccccccc-cccc-4ccc-8ccc-cccccccccccc', 'dddddddd-dddd-4ddd-8ddd-dddddddddddd')) {
                throw 'Graph permission must target app identity, not login identity.'
            }
            return '{"id":"permission-grant"}'
        }
        if ($joined -match 'federatedIdentityCredentials' -and $joined -match '--method get') { return '{"value":[]}' }
        if ($joined -match 'federatedIdentityCredentials' -and $joined -match '--method post') {
            $bodyIndex = [array]::IndexOf($arguments, '--body')
            $body = Get-Content -Raw -LiteralPath $arguments[$bodyIndex + 1].TrimStart('@') | ConvertFrom-Json
            if ($body.subject -ne '88888888-8888-4888-8888-888888888888' -or
                @($body.audiences).Count -ne 1 -or $body.audiences[0] -ne 'api://AzureADTokenExchange') {
                throw 'Invalid login identity trust.'
            }
            return '{"id":"99999999-9999-4999-8999-999999999999"}'
        }
        if ($joined -match '^ad (app|sp) list') { return '[]' }
        if ($joined -match '^rest --method post --url https://graph.microsoft.com/v1.0/applications') {
            $bodyIndex = [array]::IndexOf($arguments, '--body')
            $body = Get-Content -Raw -LiteralPath $arguments[$bodyIndex + 1].TrimStart('@') | ConvertFrom-Json
            if ($body.web.implicitGrantSettings.enableIdTokenIssuance -ne $true -or
                $body.web.implicitGrantSettings.enableAccessTokenIssuance -ne $false) {
                throw 'New registration must permit hybrid ID tokens and forbid implicit access tokens.'
            }
            return '{"id":"55555555-5555-4555-8555-555555555555","appId":"66666666-6666-4666-8666-666666666666","tags":["test"]}'
        }
        if ($joined -match '^rest --method patch --url https://graph.microsoft.com') {
            $bodyIndex = [array]::IndexOf($arguments, '--body')
            $body = Get-Content -Raw -LiteralPath $arguments[$bodyIndex + 1].TrimStart('@') | ConvertFrom-Json -AsHashtable
            if ($body.ContainsKey('web')) {
                if ($body.web.implicitGrantSettings.enableIdTokenIssuance -ne $true -or
                    $body.web.implicitGrantSettings.enableAccessTokenIssuance -ne $false) {
                    throw 'Updated registration must permit hybrid ID tokens and forbid implicit access tokens.'
                }
            }
            if ($body.ContainsKey('appRoleAssignmentRequired') -and $body.appRoleAssignmentRequired -eq $false -and -not $state.ReadinessChecked) {
                throw 'App assignment may only be disabled after new group authorization is ready.'
            }
            return
        }
        if ($joined -match '^ad sp create') { return '{"id":"77777777-7777-4777-8777-777777777777"}' }
        if ($joined -match '^deployment sub create') {
            $parameterIndex = [array]::IndexOf($arguments, '--parameters')
            $deploymentParameters = Get-Content -Raw -LiteralPath $arguments[$parameterIndex + 1].TrimStart('@') | ConvertFrom-Json
            if ($deploymentParameters.parameters.siteTitle.value -ne 'Yeti & <Signer>') {
                throw 'Installer must pass the selected title unchanged to Bicep.'
            }
            $names = & $nameFactory -Suffix $deploymentParameters.parameters.suffix.value -BaseName $deploymentParameters.parameters.resourceBaseName.value
            $registry = $names.Registry
            $vault = "https://$($names.Vault).vault.azure.net/"
            return "{`"properties`":{`"provisioningState`":`"Succeeded`",`"outputs`":{`"keyVaultUri`":{`"value`":`"$vault`"},`"analysisRegistryName`":{`"value`":`"$registry`"},`"loginIdentityPrincipalId`":{`"value`":`"88888888-8888-4888-8888-888888888888`"},`"appIdentityPrincipalId`":{`"value`":`"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa`"}}}}"
        }
        if ($joined -match '^deployment group create') {
            $imageParameter = @($arguments | Where-Object { $_ -like 'workerImage=*' })
            if ($imageParameter.Count -eq 1) {
                $names = & $nameFactory -Suffix ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('44444444-4444-4444-8444-444444444444|rd-codesigning'))).ToLowerInvariant().Substring(0, 12)) -BaseName $state.PreviewBaseName
                $job = if ($joined -match 'codesigning-signing') { $names.SigningJob } else { 'job-pssa-test' }
                $state.JobImages[$job] = $imageParameter[0].Substring('workerImage='.Length)
            }
            if ($joined -match 'codesigning-signing') {
                if ($joined -notmatch 'enableSigning=false' -or $joined -notmatch 'enableCertificateActivation=true' -or
                    $joined -notmatch [regex]::Escape("signer@$($state.WorkerDigest)")) { throw 'Signer must be digest-pinned and certificate-controlled.' }
            }
            if ($joined -match 'codesigning-analysis-ready') {
                if ($joined -notmatch [regex]::Escape("pssa-worker@$($state.WorkerDigest)")) { throw 'Worker must deploy by verified immutable digest.' }
                $names = & $nameFactory -Suffix ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('44444444-4444-4444-8444-444444444444|rd-codesigning'))).ToLowerInvariant().Substring(0, 12)) -BaseName $state.PreviewBaseName
                if ($joined -notmatch [regex]::Escape("foundryName=$($names.Foundry)") -or $joined -notmatch 'foundryDeployment=code-review' -or
                    $joined -notmatch [regex]::Escape("storageName=$($names.Storage)") -or $joined -notmatch [regex]::Escape("vnetName=$($names.Vnet)")) {
                    throw 'Worker must reuse the configured solution Foundry account and deployment.'
                }
                return '{"properties":{"provisioningState":"Succeeded","outputs":{"jobName":{"value":"job-pssa-test"}}}}'
            }
            return '{"properties":{"provisioningState":"Succeeded"}}'
        }
        if ($joined -match '^acr build') {
            $index = [array]::IndexOf($arguments, '--subscription')
            $context = $arguments[$index + 2]
            if ($joined -match 'worker\\signing.Dockerfile') {
                foreach ($required in @('dist\src\signing\main.js', 'worker\signing.Dockerfile', 'dist\test\verify-authenticode.js', 'test\authenticode.test.ps1')) {
                    if (-not (Test-Path -LiteralPath (Join-Path $context $required))) { throw "Missing signer validation asset: $required" }
                }
                foreach ($excluded in @('.env', '.git', 'node_modules', '.azure')) {
                    if (Test-Path -LiteralPath (Join-Path $context $excluded)) { throw "Unsafe signer context entry: $excluded" }
                }
                return '{}'
            }
            foreach ($required in @('package.json', 'package-lock.json', 'dist\src\analysis\main.js', 'dist\src\analysis\gitleaks.js', 'dist\src\analysis\assessment.js',
                'worker\powershell\Invoke-StaticAnalysis.ps1', 'worker\gitleaks\config.toml',
                'worker\gitleaks\requirements.json', 'worker\gitleaks\install.mjs', '.dockerignore')) {
                if (-not (Test-Path -LiteralPath (Join-Path $context $required))) { throw "Missing worker context entry: $required" }
            }
            foreach ($excluded in @('.env', '.git', 'test', 'dist\test', 'node_modules', '.azure')) {
                if (Test-Path -LiteralPath (Join-Path $context $excluded)) { throw "Unsafe worker context entry: $excluded" }
            }
            $contextNames = @(Get-ChildItem -LiteralPath $context -Force | Select-Object -ExpandProperty Name | Sort-Object)
            if (($contextNames -join ',') -ne '.dockerignore,dist,LICENSE,NOTICE,package-lock.json,package.json,worker') {
                throw 'Worker context must contain only runtime assets, dependency manifests and legal files.'
            }
            if ('--no-logs' -notin $arguments) { throw 'ACR logs must not contaminate JSON command output.' }
            $state.ContextChecked = $true
            return '{}'
        }
        if ($joined -match '^acr repository show') { return ($state.WorkerDigest | ConvertTo-Json -Compress) }
        if ($joined -match '^containerapp job start') { return '{"name":"worker-test"}' }
        if ($joined -match '^containerapp job execution show') { return "{`"properties`":{`"status`":`"$($state.WorkerExecutionStatus)`"}}" }
        if ($joined -match '^webapp config appsettings set') {
            if ($state.WorkerExecutionStatus -ne 'Succeeded') { throw 'Analysis activated before a successful worker execution.' }
            return '[]'
        }
        if ($joined -match '^webapp deploy') {
            $state.ReadinessChecked = $false
            $index = [array]::IndexOf($arguments, '--src-path')
            $archive = [System.IO.Compression.ZipFile]::OpenRead($arguments[$index + 1])
            try {
                $entries = @($archive.Entries.FullName)
                if ('dist/src/server.js' -notin $entries -or 'dist/public/pilot.js' -notin $entries) { throw 'Deployment bundle incomplete.' }
                if (@($entries | Where-Object { $_ -match '(^\.env|^\.git|^src/|^test/|^dist/test/)' }).Count -gt 0) { throw 'Unsafe deployment archive contents.' }
                $state.ArchiveChecked = $true
            } finally { $archive.Dispose() }
            return '{"status":"success"}'
        }
    }
    throw "Unexpected Azure call in offline test: $joined"
}.GetNewClosure())
Set-Item -Path Function:Read-Host -Value ({
    param([string]$Prompt)
    if (($Prompt -notlike 'Functional base name*' -and $Prompt -notlike 'Confirm BOTH Graph*' -and $Prompt -notlike 'Confirm costs*') -or $state.PromptAnswers.Count -eq 0) {
        throw "Unexpected installer prompt: $Prompt"
    }
    $state.PromptCount++
    return $state.PromptAnswers.Dequeue()
}.GetNewClosure())
try {
    $installer = Join-Path $root 'scripts\install-codesigning.ps1'
    $parameters = @{
        SubscriptionId = '44444444-4444-4444-8444-444444444444'
        ResourceGroupName = 'RD-CodeSigning'; NetworkCidr = '172.16.0.0/24'
        ResourceBaseName = 'cs'
        WhatIf = $true
        SiteTitle = 'Yeti & <Signer>'
    }
    & $installer @parameters
    Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment sub what-if' }).Count 1 'ARM preview invoked'
    Assert-Equal @($state.Calls | Where-Object { $_ -match '(^deployment sub create|^ad |--method (post|patch)|^provider register|^webapp deploy)' }).Count 0 'what-if has no Azure mutations'
    $parameters.Remove('ResourceBaseName')
    $state.PromptAnswers.Enqueue(' ')
    $state.PromptAnswers.Enqueue('')
    & $installer @parameters
    Assert-Equal $state.PromptCount 2 'missing required base name prompts again after invalid input'
    Assert-Equal $state.PreviewBaseName 'codesigning' 'Enter accepts the validated default base name'
    $state.ExistingGroup = $true
    $state.Scenario = 'preserve-groups'
    & $installer @parameters
    $state.Scenario = 'preview'
    & $installer @parameters
    Assert-Equal $state.PreviewBaseName '' 'legacy installation reuses original naming without a prompt'
    $parameters.ResourceBaseName = 'other-name'
    $state.Calls.Clear()
    Assert-Throws { & $installer @parameters } 'legacy installation rejects renaming'
    Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment sub ' }).Count 0 'legacy rename rejected before preview'
    $state.SavedBaseName = 'finance-signing'
    $parameters.Remove('ResourceBaseName')
    & $installer @parameters
    Assert-Equal $state.PreviewBaseName 'finance-signing' 'named installation reuses the saved base without a prompt'
    $parameters.ResourceBaseName = 'different'
    Assert-Throws { & $installer @parameters } 'named installation rejects a changed base'
    $state.ExistingGroup = $false
    $state.SavedBaseName = $null
    $parameters.ResourceBaseName = 'cs'
    $state.Scenario = 'worker-vnet'
    $state.Calls.Clear()
    & $installer @parameters
    Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment sub what-if' }).Count 1 'verified worker subnet accepted'
    Assert-Equal @($state.Calls | Where-Object { $_ -match '^(acr |containerapp |deployment sub create|webapp config appsettings set)' }).Count 0 'worker what-if has no provisioning/build/activation'
    $state.Scenario = 'worker-vnet-mismatch'
    $state.Calls.Clear()
    Assert-Throws { & $installer @parameters } 'mismatched worker subnet rejected'
    $state.Scenario = 'worker-permission'
    $state.Calls.Clear()
    Assert-Throws { & $installer @parameters } 'worker permissions checked before provisioning'
    Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment sub ' }).Count 0 'missing worker rights stop before preview'
    $state.Scenario = 'collision'
    $state.Calls.Clear()
    Assert-Throws { & $installer @parameters } 'installer rejects subscription overlap'
    Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment sub ' }).Count 0 'collision stops before preview/deploy'
    $state.Scenario = 'permission'
    $state.Calls.Clear()
    Assert-Throws { & $installer @parameters } 'installer rejects insufficient subscription read access'
    Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment sub ' }).Count 0 'permissions stop before preview/deploy'
    Write-Host 'PASS: mocked installer what-if, conflict and permission checks; no cloud access.'
    if (Test-Path -LiteralPath (Join-Path $root 'dist\src\server.js')) {
        Set-Item -Path Function:npm -Value ({
            $state.NpmCalls.Add($args -join ' ')
            $global:LASTEXITCODE = 0
        }.GetNewClosure())
        Set-Item -Path Function:Invoke-WebRequest -Value ({
            param([string]$Uri, [int]$TimeoutSec, [switch]$SkipHttpErrorCheck, [int]$MaximumRedirection,
                [string]$ErrorAction, [string]$ErrorVariable, [string]$UserAgent, [hashtable]$Headers)
            if ($Uri -match '/(healthz|readyz)$' -or $state.GateOpen) {
                if ($Uri.EndsWith('/readyz')) { $state.ReadinessChecked = $true }
                return [pscustomobject]@{ StatusCode = 200; Content = '{"status":"pilot_ready","mode":"cloud-pilot","checks":{"authorization":true,"administration":true}}' }
            }
            if ($UserAgent -ne 'Mozilla/5.0' -or $Headers.Accept -ne 'text/html') {
                throw 'Anonymous login verification must send a browser request.'
            }
            if ($state.RedirectMode -in @('direct', 'wrong-client', 'code-only', 'id-token-only')) {
                $client = if ($state.RedirectMode -eq 'wrong-client') { 'wrong-client' } else { '66666666-6666-4666-8666-666666666666' }
                $responseType = switch ($state.RedirectMode) {
                    'code-only' { 'code' }
                    'id-token-only' { 'id_token' }
                    default { 'code%20id_token' }
                }
                $callback = [uri]::EscapeDataString("$(([uri]$Uri).GetLeftPart([UriPartial]::Authority))/.auth/login/aad/callback")
                return [pscustomobject]@{ StatusCode = 302; Headers = @{
                    Location = @("https://login.microsoftonline.com/11111111-1111-4111-8111-111111111111/oauth2/v2.0/authorize?response_type=$responseType&client_id=$client&redirect_uri=$callback")
                } }
            }
            [pscustomobject]@{ StatusCode = 302; Headers = @{ Location = @('/.auth/login/aad') } }
        }.GetNewClosure())
        try {
            $state.Scenario = 'install'
            $state.Calls.Clear()
            $parameters.Remove('WhatIf')
            $parameters.Approve = $false
            $state.PromptAnswers.Enqueue('NO')
            Assert-Throws { & $installer @parameters } 'combined Graph consent requires explicit confirmation'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment sub create' }).Count 0 'no infrastructure mutation before Graph consent'
            $state.PromptAnswers.Enqueue('GRAPH')
            $state.PromptAnswers.Enqueue('INSTALL')
            & $installer @parameters
            $parameters.Approve = $true
            $state.Calls.Clear()
            $installerMessages = @(& $installer @parameters 6>&1 | ForEach-Object { [string]$_ })
            Assert-Equal $installerMessages[-2] ".\scripts\Setup-Email.ps1 -SubscriptionId '$($parameters.SubscriptionId)' -ResourceGroupName '$($parameters.ResourceGroupName)'" 'completed installer prints EXO setup with prefilled target and interactive addresses'
            Assert-Equal $state.ArchiveChecked $true 'safe ZIP checked'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment sub create' }).Count 1 'one deployment'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^webapp deploy' }).Count 1 'one ZIP deployment'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^webapp deploy.*--track-status false' }).Count 1 'readiness verified independently of runtime tracking'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment group create' }).Count 3 'website gate, analysis and signer deployment'
            Assert-Equal $state.ContextChecked $true 'default installation builds analysis in a safe context'
            Assert-Equal @($state.Calls | Where-Object { $_ -match 'federatedIdentityCredentials.*--body' }).Count 1 'login trust configured'
            Assert-Equal @($state.Calls | Where-Object { $_ -match 'appRoleAssignments.*--body' }).Count 2 'both required Graph grants'
            Assert-Equal @($state.Calls | Where-Object { $_ -match 'authenticationMethodConfigurations.*--method (post|patch)' }).Count 0 'Authenticator policy is read only'
            Assert-Equal ('ci --omit=dev --ignore-scripts' -in $state.NpmCalls) $true 'production dependency restoration'
            $gateIndex = $state.Calls.FindIndex([Predicate[string]]{ param($call) $call -match '^deployment group create' })
            $zipIndex = $state.Calls.FindIndex([Predicate[string]]{ param($call) $call -match '^webapp deploy' })
            Assert-Equal ($gateIndex -lt $zipIndex) $true 'gate enabled before application publication'
            $zipIndex = $state.Calls.FindIndex([Predicate[string]]{ param($call) $call -match '^webapp deploy' })
            $adminIndex = $state.Calls.FindIndex([Predicate[string]]{ param($call) $call -match '^webapp config appsettings set.*ADMINISTRATION_ENABLED=true' })
            Assert-Equal ($adminIndex -gt $zipIndex) $true 'administration activation follows code publication'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^provider show.*Microsoft.KeyVault' }).Count 1 'Key Vault provider preflight'
            Assert-Equal @($state.Calls | Where-Object { $_ -match 'appRoleAssignments.*--body' }).Count 2 'metadata read is granted separately from membership read'
            $parameters.ResourceBaseName = 'Finance-Signing'
            $state.Calls.Clear()
            & $installer @parameters
            Assert-Equal $state.PreviewBaseName 'finance-signing' 'custom base is normalized for complete installation'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^webapp deploy --name app-finance-signing-' }).Count 1 'custom App Service receives the web package'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^acr build --registry crfinancesigning' }).Count 2 'custom registry receives analysis and signer images'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^webapp config appsettings set.*KEY_VAULT_URI=https://kv-finances-' }).Count 1 'custom shortened Key Vault is activated'
            $state.RedirectMode = 'direct'
            & $installer @parameters
            $state.RedirectMode = 'wrong-client'
            Assert-Throws { & $installer @parameters } 'wrong Entra client never passes login verification'
            foreach ($mode in @('code-only', 'id-token-only')) {
                $state.RedirectMode = $mode
                Assert-Throws { & $installer @parameters } 'incompatible callback flow never passes login verification'
            }
            $state.RedirectMode = $null
            $state.GateOpen = $true
            Assert-Throws { & $installer @parameters } 'public webpage never reports successful protected deployment'
            $state.GateOpen = $false
            $state.Calls.Clear()
            & $installer @parameters
            Assert-Equal $state.ContextChecked $true 'safe worker build context checked'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^deployment group create' }).Count 3 'website gate and both mandatory workers'
            $executionIndex = $state.Calls.FindIndex([Predicate[string]]{ param($call) $call -match '^containerapp job execution show' })
            $activationIndex = $state.Calls.FindIndex([Predicate[string]]{ param($call) $call -match '^webapp config appsettings set' })
            Assert-Equal ($executionIndex -ge 0 -and $activationIndex -gt $executionIndex) $true 'activation only after successful worker run'
            $state.WorkerExecutionStatus = 'Failed'
            $state.Calls.Clear()
            Assert-Throws { & $installer @parameters } 'failed worker prevents activation'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^webapp config appsettings set' }).Count 0 'no activation on worker failure'
            $state.WorkerExecutionStatus = 'Succeeded'
            $state.WorkerDigest = 'invalid'
            $state.Calls.Clear()
            Assert-Throws { & $installer @parameters } 'invalid registry digest prevents worker deployment'
            Assert-Equal @($state.Calls | Where-Object { $_ -match '^(containerapp |webapp config appsettings set)' }).Count 0 'no execution/activation with invalid digest'
            $state.Scenario = 'update'
            foreach ($savedBase in @($null, 'finance-signing')) {
                $state.SavedBaseName = $savedBase
                $state.Calls.Clear()
                & (Join-Path $root 'scripts\Update-Azure.ps1') -ResourceGroupName 'RD-CodeSigning' -WhatIf -SkipTests
                Assert-Equal @($state.Calls | Where-Object { $_ -match '^containerapp job show' }).Count 2 'updater discovers both legacy or named jobs'
                Assert-Equal @($state.Calls | Where-Object { $_ -match '^(acr build|webapp deploy|containerapp job update|deployment )' }).Count 0 'update preview does not mutate Azure'
            }
            $state.ExtraUpdateApp = $true
            & (Join-Path $root 'scripts\Update-Azure.ps1') -ResourceGroupName 'RD-CodeSigning' -WhatIf -SkipTests
            $state.SavedBaseName = $null
            Assert-Throws { & (Join-Path $root 'scripts\Update-Azure.ps1') -ResourceGroupName 'RD-CodeSigning' -WhatIf -SkipTests } 'legacy updater still rejects ambiguous names'
            $runtimePackage = Join-Path ([IO.Path]::GetTempPath()) "codesigning-package-$([guid]::NewGuid().ToString('N'))"
            try {
                & node (Join-Path $root 'scripts\build-package.mjs') --skip-build --out $runtimePackage | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'Standalone package build failed.' }
                & {
                    function node { throw 'Package mode must never execute Node.js.' }
                    function npm { throw 'Package mode must never execute npm.' }
                    function Get-Command {
                        param($Name)
                        if ($Name -in @('node', 'npm')) { throw 'Package mode must not require Node.js or npm.' }
                        Microsoft.PowerShell.Core\Get-Command -Name $Name -ErrorAction Stop
                    }
                    $state.Scenario = 'install'
                    $state.ExtraUpdateApp = $false
                    $state.WorkerDigest = 'sha256:' + ('a' * 64)
                    $state.Calls.Clear()
                    & (Join-Path $runtimePackage 'scripts\install-codesigning.ps1') @parameters
                    $deploy = @($state.Calls | Where-Object { $_ -match '^webapp deploy' })
                    Assert-Equal $deploy.Count 1 'standalone installer publishes one web package without Node/npm'
                    Assert-Equal ($deploy[0].Contains((Join-Path $runtimePackage 'artifacts\web.zip'))) $true 'installer publishes the original prebuilt ZIP'

                    $state.Scenario = 'update'
                    $state.Calls.Clear()
                    $updater = Join-Path $runtimePackage 'scripts\Update-Azure.ps1'
                    & $updater -ResourceGroupName 'RD-CodeSigning' -WhatIf
                    Assert-Equal @($state.Calls | Where-Object { $_ -match '^(acr build|webapp deploy|containerapp job update)' }).Count 0 'package update preview needs no Node/npm and changes nothing'
                    function Start-Sleep { param([int]$Seconds) }
                    function Invoke-RestMethod { param($Uri, $Headers) return 'current.zip' }
                    $originalWebRequest = ${function:Invoke-WebRequest}
                    function Invoke-WebRequest {
                        param($Uri, $Headers, $OutFile, $HttpVersion, $ConnectionTimeoutSeconds, $OperationTimeoutSeconds,
                            $TimeoutSec, [switch]$SkipHttpErrorCheck, $MaximumRedirection, $ErrorAction, $UserAgent)
                        if ($OutFile) {
                            Copy-Item -LiteralPath (Join-Path $runtimePackage 'artifacts\web.zip') -Destination $OutFile
                        } else {
                            & $originalWebRequest @PSBoundParameters
                        }
                    }
                    & $updater -ResourceGroupName 'RD-CodeSigning' -Components Web -Approve
                    Assert-Equal $state.DeployedArchive (Join-Path $runtimePackage 'artifacts\web.zip') 'updater publishes and verifies the unchanged web ZIP without Node/npm'
                    [IO.File]::WriteAllBytes((Join-Path $runtimePackage 'artifacts\web.zip'), [byte[]]@(1, 2, 3))
                    $state.Calls.Clear()
                    Assert-Throws { & $updater -WhatIf } 'updater rejects a modified web artifact before Azure calls'
                    Assert-Throws { & (Join-Path $runtimePackage 'scripts\install-codesigning.ps1') @parameters } 'installer rejects a modified web artifact before Azure calls'
                    Assert-Equal $state.Calls.Count 0 'corrupt packages never access Azure'
                }
            } finally { Remove-Item -LiteralPath $runtimePackage -Recurse -Force }
            Write-Host 'PASS: fully mocked Entra creation, deployment, safe ZIP packaging and readiness; no cloud access.'
        } finally {
            Remove-Item Function:\npm
            Remove-Item Function:\Invoke-WebRequest
        }
    } else {
        Write-Host 'Packaging test needs npm run build first; parser/network/what-if tests completed.'
    }
} finally {
    Remove-Item Function:\az
    Remove-Item Function:\Read-Host
}

$updateAst = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'scripts\Update-Azure.ps1'), [ref]$null, [ref]$null)
$updateFunctions = $updateAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @('Get-JobImage', 'Set-JobImage', 'Update-Job')
}, $false)
foreach ($definition in $updateFunctions) { . ([scriptblock]::Create($definition.Extent.Text)) }
$SubscriptionId = '44444444-4444-4444-8444-444444444444'
$ResourceGroupName = 'RD-CodeSigning'
$JobTimeoutMinutes = 60
$jobState = [pscustomobject]@{ Image = 'previous-image'; Timeout = 600; Status = 'Succeeded'; WrongTimeoutOnce = $false
    UpdatingOnce = $true; Trigger = 'Schedule'; ManualStarts = 0; EventStarts = 0; ExecutionReads = 0 }
function Start-Sleep { param([int]$Seconds) }
function Invoke-AzJson {
    param([string[]]$Arguments)
    $queryIndex = [array]::IndexOf($Arguments, '--query')
    $query = if ($queryIndex -ge 0) { $Arguments[$queryIndex + 1] } else { '' }
    if ($Arguments[2] -eq 'update') {
        Assert-Equal ($Arguments -contains '--no-wait') $true 'avoid unbounded Azure CLI update poller'
        $jobState.Image = $Arguments[[array]::IndexOf($Arguments, '--image') + 1]
        $timeoutIndex = [array]::IndexOf($Arguments, '--replica-timeout')
        if ($timeoutIndex -ge 0) { $jobState.Timeout = [int]$Arguments[$timeoutIndex + 1] }
        return 'Succeeded'
    }
    if ($query -eq 'properties.template.containers[0].image') { return $jobState.Image }
    if ($query -eq 'properties.configuration.replicaTimeout') {
        if ($jobState.WrongTimeoutOnce -and $jobState.Image -eq 'new-image') {
            $jobState.WrongTimeoutOnce = $false
            return 600
        }
        return $jobState.Timeout
    }
    if ($query.StartsWith('{state:')) {
        if ($jobState.UpdatingOnce) { $jobState.UpdatingOnce = $false; return @{ state = 'Updating'; image = $jobState.Image; timeout = $jobState.Timeout } }
        $timeout = $jobState.Timeout
        if ($jobState.WrongTimeoutOnce -and $jobState.Image -eq 'new-image') { $jobState.WrongTimeoutOnce = $false; $timeout = 600 }
        return @{ state = 'Succeeded'; image = $jobState.Image; timeout = $timeout }
    }
    if ($query -eq 'properties.configuration.triggerType') { return $jobState.Trigger }
    if ($query -eq 'properties.template') {
        return @{ containers = @(@{ name = 'worker'; image = $jobState.Image; env = @(
            @{ name = 'REQUIRED_SETTING'; value = 'preserved' }, @{ name = 'SIGNING_ENABLED'; value = 'true' }, @{ name = 'SIGNING_AUTO_ACTIVATE'; value = 'true' }) }) }
    }
    if ($Arguments[2] -eq 'start') {
        if ($jobState.Trigger -eq 'Event') {
            Assert-Equal ($Arguments -contains '--yaml') $false 'event health execution uses the current default template'
            Assert-Equal ($Arguments -contains '--no-wait') $true 'event health start is bounded'
            $jobState.EventStarts++
            return $null
        }
        $definition = Get-Content -LiteralPath $Arguments[[array]::IndexOf($Arguments, '--yaml') + 1] -Raw | ConvertFrom-Json
        Assert-Equal ($definition.containers[0].env | Where-Object name -EQ SIGNING_ENABLED).value 'false' 'manual verification cannot sign'
        Assert-Equal ($definition.containers[0].env | Where-Object name -EQ SIGNING_AUTO_ACTIVATE).value 'false' 'manual verification cannot activate certificate-controlled signing'
        Assert-Equal ($definition.containers[0].env | Where-Object name -EQ REQUIRED_SETTING).value 'preserved' 'execution preserves required configuration'
        $jobState.ManualStarts++
        return $null
    }
    if ($Arguments[2] -eq 'execution') {
        $jobState.ExecutionReads++
        if ($jobState.Trigger -eq 'Manual' -and $jobState.ExecutionReads -gt 3) { throw 'Immediate manual execution was incorrectly filtered out.' }
        return [pscustomobject]@{ name = 'test-run'; status = $jobState.Status
            start = [DateTime]::UtcNow.ToString('o'); image = $jobState.Image }
    }
    throw "Unexpected update call: $($Arguments -join ' ')"
}
try {
    Update-Job 'job-pssa-test' 'new-image' -ReplicaTimeout 3600
    Assert-Equal $jobState.Image 'new-image' 'analysis image updated'
    Assert-Equal $jobState.Timeout 3600 'large-file timeout verified after rollout'
    $jobState.Trigger = 'Manual'; $jobState.ExecutionReads = 0
    Update-Job 'job-signing-test' 'new-image'
    Assert-Equal $jobState.ManualStarts 1 'manual job explicitly executes the new image'
    $jobState.Trigger = 'Event'; $jobState.ExecutionReads = 0
    Update-Job 'job-pssa-test' 'new-image'
    Assert-Equal $jobState.EventStarts 1 'empty event queues do not stall image verification'
    $jobState.Trigger = 'Schedule'
    foreach ($failure in @('execution', 'timeout-verification')) {
        $jobState.Image = 'previous-image'; $jobState.Timeout = 600
        $jobState.Status = if ($failure -eq 'execution') { 'Failed' } else { 'Succeeded' }
        $jobState.WrongTimeoutOnce = $failure -eq 'timeout-verification'
        Assert-Throws { Update-Job 'job-pssa-test' 'new-image' -ReplicaTimeout 3600 } "failed $failure update"
        Assert-Equal $jobState.Image 'previous-image' 'failed update restores image'
        Assert-Equal $jobState.Timeout 600 'failed update restores previous timeout'
    }
    Write-Host 'PASS: analysis timeout rollout, verification and rollback; no cloud access.'
} finally {
    Remove-Item Function:\Invoke-AzJson
    Remove-Item Function:\Start-Sleep
}

& {
    $fixture = Join-Path ([IO.Path]::GetTempPath()) "codesigning-release-$([guid]::NewGuid().ToString('N'))"
    $package = Join-Path $fixture 'package'
    $output = Join-Path $fixture 'output'
    $script = Join-Path $root 'scripts\Release-Package.ps1'
    $commit = 'a' * 40
    $version = '1.0.2026120405'
    try {
        $null = New-Item -ItemType Directory -Path (Join-Path $package 'dist\src'), (Join-Path $package 'artifacts')
        $content = @{
            'dist/src/version.js' = "export const applicationVersion = `"$version`";"
            'artifacts/web.zip' = 'synthetic deployable archive'
            '.dockerignore' = 'node_modules'
        }
        $manifest = @{ format='codesigning-installation-package-v2'; version=$version; sourceCommit=$commit; files=@{} }
        foreach ($entry in $content.GetEnumerator()) {
            $path = Join-Path $package $entry.Key
            [IO.File]::WriteAllText($path, $entry.Value)
            $manifest.files[$entry.Key] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $manifestPath = Join-Path $package 'package-manifest.json'
        $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath
        Assert-Throws { & $script -PackageRoot $package -SourceCommit ('b' * 40) -OutputDirectory $output } 'release rejects a stale source commit'
        Assert-Throws { & $script -PackageRoot $package -SourceCommit $commit -OutputDirectory (Join-Path $package 'output') } 'release output cannot archive itself'
        $manifest.version = "$version-dev"
        $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath
        $compiled = Join-Path $package 'dist\src\version.js'
        [IO.File]::WriteAllText($compiled, "export const applicationVersion = `"$version-dev`";")
        $manifest.files['dist/src/version.js'] = (Get-FileHash -LiteralPath $compiled -Algorithm SHA256).Hash.ToLowerInvariant()
        $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath
        Assert-Throws { & $script -PackageRoot $package -SourceCommit $commit -OutputDirectory $output } 'release rejects dev-suffixed packages'
        $manifest.version = $version
        [IO.File]::WriteAllText($compiled, $content['dist/src/version.js'])
        $manifest.files['dist/src/version.js'] = (Get-FileHash -LiteralPath $compiled -Algorithm SHA256).Hash.ToLowerInvariant()
        $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath
        $release = & $script -PackageRoot $package -SourceCommit $commit -OutputDirectory $output
        Assert-Equal $release.Version $version 'release retains the stable application version'
        $zip = [IO.Compression.ZipFile]::OpenRead($release.Archive)
        try {
            Assert-Equal $zip.Entries.Count ($manifest.files.Count + 1) 'ZIP contains the package contents, not a wrapper folder'
            Assert-Equal ($null -ne $zip.GetEntry('package-manifest.json')) $true 'ZIP contains its manifest at the root'
            foreach ($entry in $manifest.files.GetEnumerator()) {
                $item = $zip.GetEntry($entry.Key)
                if (!$item) { throw "Release ZIP missing $($entry.Key)" }
                $stream = $item.Open()
                try { $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant() }
                finally { $stream.Dispose() }
                Assert-Equal $hash $entry.Value "release ZIP preserves $($entry.Key), including hidden files"
            }
        } finally { $zip.Dispose() }
        $archiveHash = (Get-FileHash -LiteralPath $release.Archive -Algorithm SHA256).Hash
        Assert-Throws { & $script -PackageRoot $package -SourceCommit $commit -OutputDirectory $output } 'existing release archives are never overwritten'
        Assert-Equal (Get-FileHash -LiteralPath $release.Archive -Algorithm SHA256).Hash $archiveHash 'existing archive stays unchanged'
        [IO.File]::WriteAllText((Join-Path $package '.dockerignore'), 'tampered')
        Assert-Throws { & $script -PackageRoot $package -SourceCommit $commit -OutputDirectory (Join-Path $fixture 'corrupt') } 'release rejects changed package files'
        Assert-Equal (Test-Path -LiteralPath (Join-Path $fixture 'corrupt')) $false 'corrupt package produces no release output'
        Write-Host 'PASS: stable release ZIP, complete manifest/hidden files, commit/version/integrity checks and overwrite protection.'
    } finally { Remove-Item -LiteralPath $fixture -Recurse -Force }
}

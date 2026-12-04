#Requires -Version 7.4

<#
.SYNOPSIS
Installs the Yeti code signer with analysis, administration and certificate-controlled signing.

.DESCRIPTION
Deploys the complete cloud pilot of the Yeti code signer into exactly one Azure resource group
(default RG-Codesigning in germanywestcentral):

    - App Service plan (B1) and Linux web app (Node 24 LTS) with a system-assigned identity
      and a dedicated user-assigned login identity (Entra sign-in without a client secret)
    - Private Storage account (Blob and Queue) reachable only through private endpoints
      and private DNS zones
    - Azure AI Foundry (AIServices) account with the model deployment 'code-review'
    - Dedicated VNet with the subnets planned by scripts/Azure-Network.ps1
      (snet-app, snet-private-endpoints and, for the analysis worker, snet-analysis)
    - Key Vault (private endpoint, purge protection) and
      the administration area with dynamic group policy
    - Analysis worker as a Container Apps job whose
      image is built in an Azure Container Registry (ACR)
    - Scheduled signer that waits for a valid imported code-signing certificate before processing

The Entra app registration and its service principal are tenant-wide directory objects and
therefore live outside the resource group. Storage is private only; the web app and Foundry use
public HTTPS endpoints protected by Entra authentication.

The script runs in these phases:

    1. Prerequisite and sign-in checks (az; Node.js 24+ and npm only for source builds; Azure Public Cloud,
       active subscription, Azure CLI default account in the same tenant)
    2. Prompts for missing parameters (subscription, resource group, network, title)
    3. Permission and resource provider checks (subscription-wide actions, ownership tags,
       App Service runtime, provider registration)
    4. Automatic selection of the first suitable regional model with available quota;
       existing installations retain their model, version and SKU
    5. Network conflict checks against all VNets in the subscription and the existing own VNet
    6. Preserve existing group settings and resolve the required Graph roles
    7. ARM what-if preview of the subscription deployment (end of a -WhatIf run)
    8. Confirmations (one combined consent for both Graph roles, costs and deployment)
    9. Build and test of the web package (from installationpackage\scripts: use the verified,
       prebuilt web ZIP without local builds or tests), creation or update of the Entra app
       registration and service principal
   10. Subscription deployment (Bicep), Graph app role assignments and login federation credential
   11. Website login protection, web package (ZIP), analysis and signer worker
       deployments with test runs; certificate-controlled signing is enabled last
   12. Readiness verification (/healthz, /readyz) and verification that anonymous requests are
       redirected to the Entra login

The recommended way is to run the copy in the installation package
(installationpackage\scripts\install-codesigning.ps1, created with every commit by scripts/build-package.mjs),
so that exactly the packaged, tested build is installed.

Partial results are never deleted automatically on failure; review them before re-running.
Re-runs are idempotent: existing resources are only accepted if they carry this solution's
ownership tag and match the expected configuration.

.PARAMETER SubscriptionId
GUID of the target Azure subscription. Prompted for if omitted. The Azure CLI default account
must belong to the same tenant (run az account set --subscription <id> first).

.PARAMETER ResourceGroupName
Name of the resource group that holds all solution resources. Default: RG-Codesigning.
Prompted for if not passed explicitly. Allowed: up to 90 characters from letters, digits,
underscore, hyphen, parentheses and periods, not ending with a period. An existing group is
only accepted if it carries this solution's ownership tag.

.PARAMETER ResourceBaseName
Required functional base name for new installations. If omitted, prompts with the validated
default codesigning; Enter accepts it. Normalized to lowercase. Allowed: 2-30 ASCII letters,
digits or single hyphens, starting with a letter and ending with a letter or digit.
Resource-type prefixes, length limits and a stable 12-character identifier produce the Azure names.
Storage and registry names omit hyphens; the base is shortened for Storage and Key Vault.
The resource group stores the base name for re-runs. Existing installations without this tag keep
their original names; a different base name is rejected rather than renaming resources.

.PARAMETER Location
Azure region for the resource group and all resources. Default: germanywestcentral.
Allowed: lowercase letters and digits only (Azure region name, for example westeurope).

.PARAMETER NetworkCidr
Private IPv4 /24 range (RFC 1918) for the solution VNet, for example 172.16.0.0/24. If omitted,
the script proposes the range of the existing own VNet or 172.16.0.0/24 and prompts until a
range without overlaps is entered. A range that overlaps an existing VNet is rejected.

.PARAMETER BackgroundImagePath
Optional local PNG, JPEG or WebP file, up to 5 MiB, uploaded to the persistent App Service
directory /home/data/codesigning-branding. Without a custom image, the background is white.
Omission preserves an existing custom background on subsequent installations.

.PARAMETER LogoIconPath
Optional local PNG, JPEG or WebP file, up to 5 MiB, uploaded as the footer logo.
Images are validated before provisioning and verified by SHA256 after upload.
Without a custom image, the packaged Yeti icon is used.
Omission preserves an existing custom logo on subsequent installations.

.PARAMETER SiteTitle
Title shown on the website. Default: Automated Code signature (or the title saved by a previous
installation). Allowed: 1 to 100 characters without control characters; leading and trailing
whitespace is trimmed.

.PARAMETER Approve
Confirms costs, resource provider registrations, new Entra directory objects and the incremental
Azure deployment for unattended runs, and skips the interactive prompt for the site title.
Also explicitly approves BOTH tenant-wide Microsoft Graph application
permissions GroupMember.ReadBasic.All and Group.ReadBasic.All. Without -Approve, missing Graph
permissions require one combined GRAPH confirmation.

.EXAMPLE
PS> .\scripts\install-codesigning.ps1

Interactive installation: prompts for the subscription, resource group,
network range and site title, and asks for every confirmation token.

.EXAMPLE
PS> .\scripts\install-codesigning.ps1 -SubscriptionId '<GUID>' -WhatIf

Preview only: runs all read-only checks and the ARM what-if. Creates no Azure resources and no
Entra objects and registers no resource providers.

.EXAMPLE
PS> .\scripts\install-codesigning.ps1 -SubscriptionId '<GUID>' -ResourceGroupName 'RG-Codesigning' -ResourceBaseName 'codesigning' -Location 'germanywestcentral' -NetworkCidr '172.16.0.0/24' -Approve

Full unattended installation including analysis, administration and signer.
New installations have no role groups until configured in Administration.

.EXAMPLE
PS> .\scripts\install-codesigning.ps1 -BackgroundImagePath '.\branding\background.jpg' -LogoIconPath '.\branding\logo.png' -SiteTitle 'Contoso code signer'

Installation with uploaded persistent local images and a custom site title.

.NOTES
AUTHOR        Andreas Lucas
OWNER         Andreas Lucas
CREATED       2026-11-01
LASTMODIFIED  2026-11-11
REQUIREMENTS  PowerShell 7.4 or later; Azure CLI signed in with az login;
              Node.js 24 or later and npm only when running from the source repository;
              Azure permissions to create the resource group and RBAC role assignments; Entra
              permissions to create app registrations; subscription-wide VNet read permission for
              the network check; quota for an available OpenAI model with Chat Completions
              and Structured Outputs in the chosen region.

-WhatIf only performs read-only checks and an ARM preview (what-if).
-Approve confirms costs, provider registrations, new Entra directory objects and the incremental
Azure deployment for unattended runs.
Role groups are configured later in Administration; updates preserve existing groups.
-Approve explicitly allows both GroupMember.ReadBasic.All and Group.ReadBasic.All for the app identity.
Model capacity is configured in Administration, not through installer parameters.
The isolated signer is installed with certificate-controlled activation.
Authenticator policies are only read and never changed automatically.
New model deployments use the SKU DataZoneStandard (processing in the EU data zone); existing
deployments keep their SKU.

These fields are kept under .NOTES because PowerShell comment-based help does not know keywords such
as .AUTHOR; an unknown keyword would make Get-Help ignore the whole help block.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$SubscriptionId,
    [string]$ResourceGroupName = 'RG-Codesigning',
    [string]$ResourceBaseName,
    [ValidatePattern('^[a-z0-9]+$')][string]$Location = 'germanywestcentral',
    [string]$NetworkCidr,
    [string]$BackgroundImagePath,
    [string]$LogoIconPath,
    [ValidateLength(1, 100)][ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) -and $_ -notmatch '[\x00-\x1f\x7f]' })][string]$SiteTitle = 'Automated Code signature',
    [switch]$Approve
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
# Network planning and conflict functions (Get-PilotSubnets, Get-NetworkConflicts, ...).
. (Join-Path $PSScriptRoot 'Azure-Network.ps1')
. (Join-Path $PSScriptRoot 'Azure-ResourceNames.ps1')
. (Join-Path $PSScriptRoot 'Codesigning-Branding.ps1')
if ($BackgroundImagePath -or $LogoIconPath) {
    $null = @(Get-CodesigningBrandingImages -BackgroundImagePath $BackgroundImagePath -LogoIconPath $LogoIconPath)
}
# Package mode support (installationpackage/ created by scripts/build-package.mjs).
. (Join-Path $PSScriptRoot 'Installation-Package.ps1')
$root = Split-Path $PSScriptRoot -Parent
# Working directory for generated files; created later and always removed in the finally block.
$temp = $null

<#
.SYNOPSIS
Runs an Azure CLI command and returns its JSON output as hashtables.
.DESCRIPTION
Appends --only-show-errors and --output json to the given arguments. A non-zero exit code
throws; the error message names only the command itself (at most the first three arguments).
.OUTPUTS
Parsed JSON (hashtable, array or scalar) or $null when the command returned no output.
#>
function Invoke-AzJson {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $result = & az @Arguments --only-show-errors --output json
    if ($LASTEXITCODE -ne 0) { throw "Azure CLI failed: az $($Arguments[0..([math]::Min(2, $Arguments.Length - 1))] -join ' ')" }
    if (-not $result) { return $null }
    return ($result -join "`n") | ConvertFrom-Json -AsHashtable
}

<#
.SYNOPSIS
Runs an npm command in the given directory.
.DESCRIPTION
Temporarily changes into $Directory, runs npm with the given arguments and always returns to the
previous location. A non-zero exit code throws.
#>
function Invoke-Npm {
    param([Parameter(Mandatory)][string[]]$Arguments, [Parameter(Mandatory)][string]$Directory)
    Push-Location $Directory
    try {
        & npm @Arguments
        if ($LASTEXITCODE -ne 0) { throw "npm $($Arguments -join ' ') failed." }
    } finally { Pop-Location }
}

<#
.SYNOPSIS
Sends a GET request to an Azure Resource Manager or Microsoft Graph URL via az rest.
.DESCRIPTION
Splits the URL into path and query string. Query parameters are written to a temporary JSON file
and passed with --url-parameters, so that characters such as '&' never reach the cmd.exe command
line of az.cmd. The temporary file is always removed, even in -WhatIf runs.
.OUTPUTS
Parsed JSON response as hashtable.
#>
function Invoke-AzRestGet {
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$Subscription)
    # az is az.cmd on Windows; cmd.exe would treat '&' in query strings as a command separator.
    # Query values therefore travel in a JSON file via --url-parameters instead of the command line.
    $uri = [uri]$Url
    $arguments = @('rest', '--method', 'get', '--url', $uri.GetLeftPart([UriPartial]::Path), '--subscription', $Subscription)
    $query = $uri.Query.TrimStart('?')
    if (-not $query) { return Invoke-AzJson $arguments }
    $parameters = [ordered]@{}
    foreach ($pair in $query.Split('&', [StringSplitOptions]::RemoveEmptyEntries)) {
        $key, $value = $pair.Split('=', 2)
        $parameters[[uri]::UnescapeDataString($key)] = if ($null -ne $value) { [uri]::UnescapeDataString($value) } else { '' }
    }
    $file = New-TemporaryFile -WhatIf:$false
    try {
        $parameters | ConvertTo-Json -Compress | Set-Content -LiteralPath $file -Encoding utf8NoBOM -WhatIf:$false
        return Invoke-AzJson ($arguments + @('--url-parameters', "@$file"))
    } finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue -WhatIf:$false }
}

<#
.SYNOPSIS
Reads all pages of a paged ARM or Microsoft Graph list and returns every entry.
.DESCRIPTION
Follows nextLink (ARM) or @odata.nextLink (Graph) until no further page exists. Only the hosts
management.azure.com and graph.microsoft.com are allowed, and every pagination link must use
HTTPS on the same host, so a manipulated response cannot redirect the signed-in token elsewhere.
A response without 'value' throws, because security checks must never run on incomplete lists.
.OUTPUTS
The entries of all pages (one pipeline object per entry).
#>
function Get-AllArmPages {
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$Subscription)
    $allowedHost = ([uri]$Url).Host
    if ($allowedHost -notin @('management.azure.com', 'graph.microsoft.com')) { throw 'Unsupported API host.' }
    do {
        $page = Invoke-AzRestGet $Url $Subscription
        if (-not $page.ContainsKey('value')) { throw 'ARM list without value; a complete check is not possible.' }
        foreach ($entry in $page.value) { $entry }
        $nextKey = if ($allowedHost -eq 'graph.microsoft.com') { '@odata.nextLink' } else { 'nextLink' }
        $Url = if ($page.ContainsKey($nextKey)) { [string]$page[$nextKey] } else { '' }
        if ($Url -and (([uri]$Url).Scheme -ne 'https' -or ([uri]$Url).Host -ne $allowedHost)) { throw 'Invalid API pagination link.' }
    } while ($Url)
}

<#
.SYNOPSIS
Tests whether the signed-in identity may perform an action at subscription scope.
.DESCRIPTION
Evaluates the permission list returned by Microsoft.Authorization/permissions: an action is
allowed if at least one permission entry matches it in actions (wildcards supported) and the
same entry does not exclude it in notActions.
.OUTPUTS
System.Boolean
#>
function Test-SubscriptionAction {
    param([object[]]$Permissions, [string]$Action)
    foreach ($permission in $Permissions) {
        if (($permission.actions | Where-Object { $Action -like $_ }) -and
            -not ($permission.notActions | Where-Object { $Action -like $_ })) { return $true }
    }
    return $false
}

<#
.SYNOPSIS
Writes a value as JSON file into the temporary working directory.
.DESCRIPTION
Used for request bodies and deployment parameters, which are passed to az as @file instead of
inline JSON to avoid command-line quoting problems. Writes UTF-8 without BOM, also during -WhatIf.
.OUTPUTS
System.String in the form @<path>, ready for use as an az argument.
#>
function Write-JsonFile {
    param([string]$Name, [object]$Value)
    $path = Join-Path $temp $Name
    $Value | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8NoBOM -WhatIf:$false
    return "@$path"
}

<#
.SYNOPSIS
Selects the first suitable regional model or preserves the existing code-review deployment.
#>
function Select-InstallationModel {
    param([array]$Available, [array]$Usages, [array]$Existing)
    if ($Existing.Count -gt 1) { throw 'Multiple code-review deployments found.' }
    $existingModel = if ($Existing.Count -eq 1) { $Existing[0] } else { $null }
    $skuName = if ($existingModel) { [string]$existingModel.sku.name } else { 'DataZoneStandard' }
    if ($skuName -notin @('Standard', 'DataZoneStandard')) { throw "Unsupported existing model SKU $skuName." }
    foreach ($entry in $Available) {
        if ($entry.kind -ne 'AIServices' -or $entry.skuName -ne 'S0') { continue }
        $model = $entry.model
        if ($model.format -ne 'OpenAI' -or $model.name -notmatch '^[a-zA-Z0-9._-]+$' -or
            $model.version -notmatch '^[a-zA-Z0-9._-]+$') { continue }
        if ($existingModel) {
            if ($model.name -ne $existingModel.properties.model.name -or
                $model.version -ne $existingModel.properties.model.version) { continue }
        } else {
            if (-not $model.ContainsKey('capabilities') -or $null -eq $model.capabilities -or
                -not $model.capabilities.ContainsKey('chatCompletion') -or
                $model.capabilities.chatCompletion -ne 'true' -or
                -not $model.capabilities.ContainsKey('jsonSchemaResponse') -or
                $model.capabilities.jsonSchemaResponse -ne 'true' -or
                -not $model.ContainsKey('lifecycleStatus') -or $model.lifecycleStatus -ne 'GenerallyAvailable') { continue }
        }
        if ($model.ContainsKey('deprecation') -and $null -ne $model.deprecation -and
            $model.deprecation.ContainsKey('inference') -and $model.deprecation.inference -and
            [datetimeoffset]::Parse($model.deprecation.inference) -le [datetimeoffset]::UtcNow) { continue }
        if (-not $model.ContainsKey('skus') -or $null -eq $model.skus) { continue }
        $skus = @($model.skus | Where-Object { $_.name -eq $skuName -and
            $_.ContainsKey('usageName') -and $_.usageName -notmatch 'finetune' })
        if ($skus.Count -ne 1) { continue }
        $sku = $skus[0]
        if ($sku.ContainsKey('deprecationDate') -and $sku.deprecationDate -and
            [datetimeoffset]::Parse($sku.deprecationDate) -le [datetimeoffset]::UtcNow) { continue }
        if (-not $sku.ContainsKey('capacity') -or $null -eq $sku.capacity) { continue }
        $capacity = $sku.capacity
        $selectedCapacity = if ($existingModel) { $existingModel.sku.capacity }
            elseif ($capacity.ContainsKey('default')) { $capacity.default }
            else { 0 }
        if ($selectedCapacity -lt 1 -or $selectedCapacity -gt 10000 -or $selectedCapacity % 1 -ne 0) { continue }
        if (($capacity.ContainsKey('minimum') -and $selectedCapacity -lt $capacity.minimum) -or
            ($capacity.ContainsKey('maximum') -and $selectedCapacity -gt $capacity.maximum) -or
            ($capacity.ContainsKey('allowedValues') -and $selectedCapacity -notin $capacity.allowedValues)) { continue }
        if ($capacity.ContainsKey('minimum') -and $capacity.ContainsKey('step')) {
            if ($capacity.step -le 0 -or ($selectedCapacity - $capacity.minimum) % $capacity.step -ne 0) { continue }
        }
        $usage = @($Usages | Where-Object { $_.name.value -eq $sku.usageName })
        if ($usage.Count -ne 1) { continue }
        $credit = if ($existingModel) { $existingModel.sku.capacity } else { 0 }
        if ($usage[0].limit - $usage[0].currentValue + $credit -lt $selectedCapacity) { continue }
        return @{ Name = $model.name; Version = $model.version; Sku = $skuName; Capacity = [int]$selectedCapacity }
    }
    throw 'No suitable model with confirmed capacity and free regional quota. Chat Completions, Structured Outputs and a GA DataZoneStandard model are required for new installations. Existing deployments are never replaced automatically.'
}

function Show-AuthenticatorGuidance {
    $policy = & az rest --method get --url 'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/MicrosoftAuthenticator' --only-show-errors --output json
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'Authenticator policy is not readable. An Authentication Policy Administrator must review the following steps.'
    } else {
        $configuration = ($policy -join "`n") | ConvertFrom-Json -AsHashtable
        Write-Host "Microsoft Authenticator policy: $($configuration.state). No automatic change."
        if ($configuration.ContainsKey('includeTargets')) {
            foreach ($target in $configuration.includeTargets) {
                Write-Host "Target $($target.id): authentication mode $($target.authenticationMode)."
            }
        } else {
            Write-Warning 'Policy has no evaluable target groups. Check the effective passwordless coverage manually.'
        }
        if ($configuration.ContainsKey('excludeTargets') -and @($configuration.excludeTargets).Count -gt 0) {
            Write-Warning 'The policy has exclusions; an administrator must check the effective user coverage.'
        }
    }
    Write-Host 'Entra > Authentication methods > Microsoft Authenticator: allow Passwordless or Any for the target groups; do not block existing methods.'
    Write-Host 'Users: register Authenticator, enable passwordless phone sign-in in the app; choose sign-in options in the Entra login.'
    Write-Host 'Authenticator MFA alone is not passwordless. No Conditional Access or authentication method policy is changed.'
}

try {
    if ($PSBoundParameters.ContainsKey('ResourceBaseName') -and [string]::IsNullOrWhiteSpace($ResourceBaseName)) {
        throw 'ResourceBaseName is required for new installations and cannot be empty.'
    }
    # Phase 1: prerequisites and sign-in checks.
    $package = $null
    if (Test-InstallationPackage $root) { $package = Assert-InstallationPackage $root }
    $tools = @('az')
    if (-not $package) { $tools += @('node', 'npm') }
    foreach ($command in $tools) {
        if (-not (Get-Command $command -ErrorAction SilentlyContinue)) { throw "$command is missing. Please install it before the installation." }
    }
    if (-not $package) {
        $nodeVersion = & node --version
        if ($LASTEXITCODE -ne 0 -or $nodeVersion -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 24) {
            throw 'Node.js 24 or later is required for source builds.'
        }
    }
    # Endpoints, DNS zones and login URLs below are specific to Azure Public Cloud.
    $cloud = Invoke-AzJson @('cloud', 'show')
    if ($cloud.name -ne 'AzureCloud') { throw 'This pilot supports Azure Public Cloud only.' }
    # Phase 2: prompts for missing parameters.
    if (-not $SubscriptionId) {
        $SubscriptionId = Read-Host 'Target subscription (GUID; run az login first)'
    }
    $SubscriptionId = ([guid]::Parse($SubscriptionId)).ToString()
    $account = Invoke-AzJson @('account', 'show', '--subscription', $SubscriptionId)
    if ($account.state -ne 'Enabled') { throw 'Subscription is not active.' }
    $tenantId = ([guid]::Parse($account.tenantId)).ToString()
    # Commands without --subscription (az ad ...) use the default account; it must be in the same tenant
    # so that Entra objects are created in the tenant of the target subscription.
    $defaultAccount = Invoke-AzJson @('account', 'show')
    if ($defaultAccount.tenantId -ne $tenantId) {
        throw "Azure CLI default account is in a different tenant. Run az account set --subscription $SubscriptionId first."
    }
    if (-not $PSBoundParameters.ContainsKey('ResourceGroupName')) {
        $answer = Read-Host 'Resource group [RG-Codesigning]'
        if ($answer) { $ResourceGroupName = $answer }
    }
    if ($ResourceGroupName.Length -gt 90 -or $ResourceGroupName -notmatch '^[a-zA-Z0-9_\-().]+$' -or $ResourceGroupName.EndsWith('.')) {
        throw 'Invalid resource group name.'
    }
    # Deterministic suffix from subscription and resource group: re-runs target the same resource names,
    # and the owner tag identifies resources that belong to this installation.
    $identityBytes = [System.Text.Encoding]::UTF8.GetBytes("$SubscriptionId|$($ResourceGroupName.ToLowerInvariant())")
    $suffix = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($identityBytes)).ToLowerInvariant().Substring(0, 12)
    $owner = "codesigning-$suffix"
    $rgId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName"
    $armBase = "https://management.azure.com/subscriptions/$SubscriptionId"
    # Phase 3: permission checks. Missing rights are detected before anything is created,
    # so a run never stops halfway because of an authorization error.
    $permissions = @(Get-AllArmPages "$armBase/providers/Microsoft.Authorization/permissions?api-version=2022-04-01" $SubscriptionId)
    $requiredActions = @('Microsoft.Network/virtualNetworks/read', 'Microsoft.Resources/subscriptions/resourceGroups/write', 'Microsoft.Authorization/roleAssignments/write')
    $requiredActions += @('Microsoft.KeyVault/vaults/write', 'Microsoft.Authorization/roleDefinitions/write',
        'Microsoft.App/managedEnvironments/write', 'Microsoft.App/jobs/write', 'Microsoft.App/jobs/start/action',
        'Microsoft.ContainerRegistry/registries/write', 'Microsoft.ContainerRegistry/registries/scheduleRun/action',
        'Microsoft.ContainerRegistry/registries/pull/read', 'Microsoft.ManagedIdentity/userAssignedIdentities/assign/action')
    foreach ($action in $requiredActions) {
        if (-not (Test-SubscriptionAction $permissions $action)) {
            throw "Subscription-wide permission missing: $action. No safe installation/network check possible."
        }
    }
    # An existing resource group is only reused if it carries this installation's owner tag.
    $groups = @(Get-AllArmPages "$armBase/resourcegroups?api-version=2024-03-01" $SubscriptionId)
    $existingGroup = @($groups | Where-Object { $_.id -eq $rgId })
    if ($existingGroup.Count -gt 0) {
        if (-not $existingGroup[0].ContainsKey('tags') -or $existingGroup[0].tags.CodeSigningOwner -ne $owner) {
            throw 'The resource group already exists and does not belong to this pilot. Choose a different name.'
        }
        if ($existingGroup[0].location -ne $Location) { throw 'Region of the existing own resource group differs.' }
    }
    if ($existingGroup.Count -gt 0) {
        $savedBaseName = if ($existingGroup[0].tags.ContainsKey('CodeSigningBaseName')) {
            [string]$existingGroup[0].tags.CodeSigningBaseName
        } else { '' }
        if ($PSBoundParameters.ContainsKey('ResourceBaseName')) {
            $requestedNames = Get-AzureResourceNames -Suffix $suffix -BaseName $ResourceBaseName
            if ($requestedNames.BaseName -cne $savedBaseName) {
                throw 'The base name of an existing installation cannot be changed. Existing resource names are preserved.'
            }
        }
        $ResourceBaseName = $savedBaseName
    } elseif (-not $PSBoundParameters.ContainsKey('ResourceBaseName')) {
        do {
            $answer = Read-Host 'Functional base name (required) [codesigning]'
            $candidate = if ($answer -eq '') { 'codesigning' } else { $answer }
            $validBaseName = $false
            try {
                $ResourceBaseName = (Get-AzureResourceNames -Suffix $suffix -BaseName $candidate).BaseName
                $validBaseName = $true
            } catch {
                Write-Warning $_.Exception.Message
            }
        } while (-not $validBaseName)
    }
    $names = Get-AzureResourceNames -Suffix $suffix -BaseName $ResourceBaseName
    $ResourceBaseName = $names.BaseName
    $appName = $names.App
    $foundryName = $names.Foundry
    $ownNetworkId = "$rgId/providers/Microsoft.Network/virtualNetworks/$($names.Vnet)"
    # Phase 5: network conflict checks against every VNet in the subscription.
    $networks = @(Get-AllArmPages "$armBase/providers/Microsoft.Network/virtualNetworks?api-version=2024-07-01" $SubscriptionId)
    $normalizedNetworks = @($networks | ForEach-Object {
        if (-not $_.properties.ContainsKey('addressSpace')) { throw 'VNet without readable address space.' }
        [pscustomobject]@{ id = $_.id; addressSpace = $_.properties.addressSpace; tags = $(if ($_.ContainsKey('tags')) { $_.tags } else { @{} }) }
    })
    $ownNetwork = @($normalizedNetworks | Where-Object { $_.id -eq $ownNetworkId })
    if ($ownNetwork.Count -gt 0 -and $ownNetwork[0].tags.CodeSigningOwner -ne $owner) { throw 'VNet name belongs to a different solution.' }
    # On re-runs the existing own VNet range is proposed, so the network plan stays stable.
    $defaultNetwork = if ($ownNetwork.Count -gt 0) { [string]$ownNetwork[0].addressSpace.addressPrefixes[0] } else { '172.16.0.0/24' }
    $defaultConflicts = @(Get-NetworkConflicts $defaultNetwork $normalizedNetworks $ownNetworkId)
    if (-not $NetworkCidr) {
        # Prompt until a range without overlaps is entered; a conflicting default is never offered.
        do {
            $prompt = if ($defaultConflicts.Count -eq 0) { "Private IPv4 /24 network [$defaultNetwork]" } else { 'Default 172.16.0.0/24 is in use/overlapping. Different private IPv4 /24 network' }
            $answer = Read-Host $prompt
            $NetworkCidr = if ($answer) { $answer } elseif ($defaultConflicts.Count -eq 0) { $defaultNetwork } else { '' }
            if (-not $NetworkCidr) { throw 'No conflict-free network specified; aborting.' }
            $null = Assert-PilotNetwork $NetworkCidr
            $conflicts = @(Get-NetworkConflicts $NetworkCidr $normalizedNetworks $ownNetworkId)
            if ($conflicts.Count -gt 0) {
                $conflicts | Format-Table NetworkId, Prefix | Out-Host
                Write-Warning 'Address range overlaps. Please enter a different network.'
            }
        } while ($conflicts.Count -gt 0)
    } elseif (@(Get-NetworkConflicts $NetworkCidr $normalizedNetworks $ownNetworkId).Count -gt 0) {
        throw "Network $NetworkCidr overlaps an existing VNet. Specify a different range."
    }
    $subnets = Get-PilotSubnets $NetworkCidr
    # Existing own VNet: subnets must match the network plan exactly; nothing is reshaped automatically.
    if ($ownNetwork.Count -gt 0) {
        $rawOwnNetwork = @($networks | Where-Object { $_.id -eq $ownNetworkId })[0]
        $existingSubnets = @($rawOwnNetwork.properties.subnets)
        if ($existingSubnets.Count -notin @(2, 3)) { throw 'Own VNet has additional/missing subnets; no automatic change.' }
        foreach ($expected in @(@{ Name = 'snet-app'; Prefix = $subnets.App }, @{ Name = 'snet-private-endpoints'; Prefix = $subnets.PrivateEndpoints })) {
            $found = @($existingSubnets | Where-Object { $_.name -eq $expected.Name })
            if ($found.Count -ne 1 -or $found[0].properties.addressPrefix -ne $expected.Prefix) {
                throw 'Existing subnets do not match the pilot network plan.'
            }
            # A third subnet means the analysis worker was installed before.
            if ($existingSubnets.Count -eq 3) {
                $workerSubnet = @($existingSubnets | Where-Object { $_.name -eq 'snet-analysis' })
                if ($workerSubnet.Count -ne 1 -or $workerSubnet[0].properties.addressPrefix -ne $subnets.Analysis -or
                    @($workerSubnet[0].properties.delegations).Count -ne 1 -or
                    $workerSubnet[0].properties.delegations[0].properties.serviceName -ne 'Microsoft.App/environments') {
                    throw 'Existing analysis subnet differs from the network plan.'
                }
            }
        }
        $appSubnet = @($existingSubnets | Where-Object { $_.name -eq 'snet-app' })[0]
        if (@($appSubnet.properties.delegations).Count -ne 1 -or $appSubnet.properties.delegations[0].properties.serviceName -ne 'Microsoft.Web/serverFarms') {
            throw 'Existing App Service subnet delegation differs.'
        }
    }
    # The web app requires the Node 24 LTS runtime on Linux; depending on the Azure CLI version,
    # runtimes are returned as plain strings or as objects with a config property.
    $runtimes = Invoke-AzJson @('webapp', 'list-runtimes', '--os', 'linux', '--subscription', $SubscriptionId)
    $runtimeConfigs = @($runtimes | ForEach-Object {
        if ($_ -is [string]) { $_ }
        elseif ($_ -is [System.Collections.IDictionary] -and $_.Contains('config')) { $_.config }
        else { throw 'Unknown Azure runtime format; the runtime cannot be verified.' }
    })
    if ('NODE:24-lts' -notin $runtimeConfigs -and 'NODE|24-lts' -notin $runtimeConfigs) { throw 'Node 24 LTS is not available as App Service runtime.' }

    # Resource providers: registration changes the subscription and therefore needs confirmation (REGISTER).
    $providers = @('Microsoft.Web', 'Microsoft.Storage', 'Microsoft.Network', 'Microsoft.CognitiveServices', 'Microsoft.ManagedIdentity',
        'Microsoft.KeyVault', 'Microsoft.App', 'Microsoft.ContainerRegistry')
    $unregistered = @()
    foreach ($provider in $providers) {
        $state = Invoke-AzJson @('provider', 'show', '--namespace', $provider, '--subscription', $SubscriptionId)
        if ($state.registrationState -ne 'Registered') { $unregistered += $provider }
    }
    if ($unregistered.Count -gt 0) {
        if ($WhatIfPreference) { throw "For the preview, register the providers first: $($unregistered -join ', '). -WhatIf registers nothing." }
        if (-not $Approve -and (Read-Host "Register subscription providers ($($unregistered -join ', '))? Type REGISTER") -cne 'REGISTER') {
            throw 'Provider registration not confirmed.'
        }
        foreach ($provider in $unregistered) {
            if ($PSCmdlet.ShouldProcess("$SubscriptionId/$provider", 'Register resource provider')) {
                $null = Invoke-AzJson @('provider', 'register', '--namespace', $provider, '--wait', '--subscription', $SubscriptionId)
            } else { throw 'Provider registration cancelled.' }
        }
    }
    # Re-run safety: every solution resource type in the group must carry this installation's owner tag;
    # foreign resources are never taken over.
    $resources = @()
    $ownDeployment = @()
    if ($existingGroup.Count -gt 0) {
        $resources = @(Get-AllArmPages "$armBase/resourceGroups/$ResourceGroupName/resources?api-version=2021-04-01" $SubscriptionId)
        foreach ($resource in $resources) {
            if ($resource.type -in @('Microsoft.Web/sites', 'Microsoft.Web/serverfarms', 'Microsoft.Storage/storageAccounts', 'Microsoft.Network/virtualNetworks', 'Microsoft.Network/privateEndpoints', 'Microsoft.Network/privateDnsZones', 'Microsoft.CognitiveServices/accounts', 'Microsoft.ManagedIdentity/userAssignedIdentities')) {
                if (-not $resource.ContainsKey('tags') -or $resource.tags.CodeSigningOwner -ne $owner) {
                    throw "Foreign resource in the solution group: $($resource.id). No automatic takeover."
                }
            }
        }
        # Phase 4: an existing 'code-review' deployment must keep its model and version.
        if (@($resources | Where-Object { $_.name -eq $foundryName -and $_.type -eq 'Microsoft.CognitiveServices/accounts' }).Count -gt 0) {
            $deployments = Invoke-AzJson @('cognitiveservices', 'account', 'deployment', 'list', '--name', $foundryName, '--resource-group', $ResourceGroupName, '--subscription', $SubscriptionId)
            $ownDeployment = @($deployments | Where-Object { $_.name -eq 'code-review' })
        }
    }
    # Select in Azure catalog order, without switching regions or replacing an existing deployment.
    $available = @(Get-AllArmPages "$armBase/providers/Microsoft.CognitiveServices/locations/$Location/models?api-version=2024-10-01" $SubscriptionId)
    $usages = @(Get-AllArmPages "$armBase/providers/Microsoft.CognitiveServices/locations/$Location/usages?api-version=2024-10-01" $SubscriptionId)
    $selectedModel = Select-InstallationModel -Available $available -Usages $usages -Existing $ownDeployment
    $ModelName = $selectedModel.Name
    $ModelVersion = $selectedModel.Version
    $modelSku = $selectedModel.Sku
    $initialCapacity = $selectedModel.Capacity
    Write-Host "Analysis model: $ModelName/$ModelVersion, $modelSku, capacity $initialCapacity. Change the model and capacity later in Administration."

    # Phase 6: access groups. On re-runs, the groups and site title saved in the app settings are the defaults.
    $savedGroups = @{}
    if ($existingGroup.Count -gt 0 -and @($resources | Where-Object { $_.type -eq 'Microsoft.Web/sites' -and $_.name -eq $appName }).Count -eq 1) {
        $settings = @(Invoke-AzJson @('webapp', 'config', 'appsettings', 'list', '--name', $appName, '--resource-group', $ResourceGroupName,
            '--subscription', $SubscriptionId) | Where-Object {
            $_.name -in @('ENTRA_REQUESTOR_GROUP_ID', 'ENTRA_APPROVER_GROUP_ID', 'ENTRA_AUDITOR_GROUP_ID', 'SITE_TITLE', 'ACCESS_POLICY_ENABLED')
        })
        foreach ($setting in $settings) { $savedGroups[$setting.name] = $setting.value }
    }
    if (-not $PSBoundParameters.ContainsKey('SiteTitle')) {
        if ($savedGroups.ContainsKey('SITE_TITLE')) { $SiteTitle = $savedGroups.SITE_TITLE }
        if (-not $Approve) {
            $answer = Read-Host "Website title [$SiteTitle]"
            if ($answer) { $SiteTitle = $answer }
        }
    }
    $SiteTitle = $SiteTitle.Trim()
    if ($SiteTitle.Length -lt 1 -or $SiteTitle.Length -gt 100 -or $SiteTitle -match '[\x00-\x1f\x7f]') {
        throw 'Website title must contain 1 to 100 characters without control characters.'
    }
    $initialGroups = @{}
    foreach ($role in @('Requestor', 'Approver', 'Auditor')) {
        $settingName = "ENTRA_$($role.ToUpperInvariant())_GROUP_ID"
        $initialGroups[$role] = if ($savedGroups.ContainsKey($settingName)) { [string]$savedGroups[$settingName] } else { '' }
    }
    Write-Host 'Role groups are configured in Administration. Existing application settings and stored group policy are preserved.'
    # Microsoft Graph service principal (well-known appId 00000003-...) and the exact app roles to grant;
    # there is deliberately no fallback to broader permissions.
    $graphApps = @(Get-AllArmPages "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId%20eq%20'00000003-0000-0000-c000-000000000000'&`$select=id,appRoles" $SubscriptionId)
    if ($graphApps.Count -ne 1) { throw 'Microsoft Graph service principal not found uniquely.' }
    $graphApp = $graphApps[0]
    $graphRole = @($graphApp.appRoles | Where-Object { $_.value -eq 'GroupMember.ReadBasic.All' -and $_.isEnabled -eq $true -and 'Application' -in $_.allowedMemberTypes })
    if ($graphRole.Count -ne 1) { throw 'The approved Graph permission GroupMember.ReadBasic.All is not available. No broader fallback.' }
    $directoryRole = @($graphApp.appRoles | Where-Object { $_.value -eq 'Group.ReadBasic.All' -and $_.isEnabled -eq $true -and 'Application' -in $_.allowedMemberTypes })
    if ($directoryRole.Count -ne 1) { throw 'Graph Group.ReadBasic.All for group metadata is not available. No broader fallback.' }
    Show-AuthenticatorGuidance

    # Phase 7: ARM what-if preview. The Bicep template is compiled to ARM JSON in a unique temporary folder.
    $temp = Join-Path ([System.IO.Path]::GetTempPath()) "codesigning-install-$([guid]::NewGuid())"
    $null = New-Item -ItemType Directory -Path $temp -WhatIf:$false
    $templatePath = Join-Path $temp 'subscription.json'
    $null = Invoke-AzJson @('bicep', 'build', '--file', (Join-Path $root 'infra\subscription.bicep'), '--outfile', $templatePath)
    # First pass: placeholder client ID and website authentication disabled, because the Entra app
    # may not exist yet. Both are replaced after the Entra app has been created.
    $parameters = @{
        resourceGroupName = @{ value = $ResourceGroupName }; location = @{ value = $Location }
        owner = @{ value = $owner }; suffix = @{ value = $suffix }; tenantId = @{ value = $tenantId }
        resourceBaseName = @{ value = $ResourceBaseName }
        clientId = @{ value = '00000000-0000-0000-0000-000000000000' }
        requestorGroupId = @{ value = $initialGroups.Requestor }
        approverGroupId = @{ value = $initialGroups.Approver }
        auditorGroupId = @{ value = $initialGroups.Auditor }
        siteTitle = @{ value = $SiteTitle }
        networkCidr = @{ value = $NetworkCidr }; appSubnetCidr = @{ value = $subnets.App }
        endpointSubnetCidr = @{ value = $subnets.PrivateEndpoints }
        modelName = @{ value = $ModelName }; modelVersion = @{ value = $ModelVersion }
        modelSku = @{ value = $modelSku }; modelCapacity = @{ value = $initialCapacity }
        enableWebsiteAuthentication = @{ value = $true }
        enablePowerShellAnalysis = @{ value = $true }
        enableAdministration = @{ value = $true }
        workerSubnetCidr = @{ value = $subnets.Analysis }
    }
    # Re-runs use the client ID saved as resource group tag, so the preview shows the real configuration.
    if ($existingGroup.Count -gt 0 -and $existingGroup[0].tags.ContainsKey('EntraClientId')) {
        $parameters.clientId.value = $existingGroup[0].tags.EntraClientId
    }
    $parameterFile = Write-JsonFile 'parameters.json' @{ parameters = $parameters }
    Write-Host "Target: $($account.name) ($SubscriptionId), tenant $tenantId, RG $ResourceGroupName, $Location, network $NetworkCidr"
    Write-Host 'Costs: App Service B1 permanently, Private Link/DNS/Storage and AI by usage. No signing, no WORM lock.'
    Write-Host 'Additional costs: Key Vault Standard, private endpoint/DNS and configuration blob. Purge protection/soft delete: 90 days, cannot be lifted early.'
    Write-Host 'Additional costs: ACR Basic, Queue private endpoint/DNS and Container Apps job by usage (started every minute).'
    Write-Host "Resource names: web $appName; storage $($names.Storage); Key Vault $($names.Vault); Foundry $foundryName; registry $($names.Registry); VNet $($names.Vnet)."
    Write-Host "Container Apps creates the Azure-managed infrastructure RG $($names.ManagedResourceGroup); solution resources stay in the chosen RG."
    Write-Host "Website title: $SiteTitle. The app system identity gets Reader only on this RG for the Owner/Contributor check."
    Write-Host "Account-only model deployment writes and subscription-level quota read are added; no model deletion or key access."
    Write-Host 'On first installation the preview uses a placeholder client ID. Entra changes are not part of the ARM what-if.'
    & az deployment sub what-if --location $Location --template-file $templatePath --parameters $parameterFile --subscription $SubscriptionId --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'ARM what-if failed.' }
    # -WhatIf ends here: everything above was read-only (apart from local temporary files).
    if ($WhatIfPreference) {
        Write-Host 'Preview finished. No Azure resources or Entra objects created.'
        return
    }
    # Phase 8: confirmations. Graph admin consent is only requested if it has not been granted already
    # to the existing web app identity (re-run).
    Write-Host 'Required tenant-wide Graph permissions: GroupMember.ReadBasic.All (memberships) and Group.ReadBasic.All (basic group metadata). -Approve explicitly approves both.'
    $existingAssignments = @()
    if ($savedGroups.Count -gt 0) {
        $existingPrincipal = Invoke-AzJson @('webapp', 'show', '--name', $appName, '--resource-group', $ResourceGroupName,
            '--subscription', $SubscriptionId, '--query', 'identity.principalId')
        if ($existingPrincipal) {
            $existingAssignments = @(Get-AllArmPages "https://graph.microsoft.com/v1.0/servicePrincipals/$existingPrincipal/appRoleAssignments" $SubscriptionId)
        }
    }
    $missingGraphRoles = @(@($graphRole[0], $directoryRole[0]) | Where-Object {
        $roleId = $_.id
        @($existingAssignments | Where-Object { $_.resourceId -eq $graphApp.id -and $_.appRoleId -eq $roleId }).Count -eq 0
    })
    $graphConsentConfirmed = [bool]$Approve
    if ($missingGraphRoles.Count -gt 0 -and -not $graphConsentConfirmed) {
        if ((Read-Host 'Confirm BOTH Graph application permissions GroupMember.ReadBasic.All and Group.ReadBasic.All: type GRAPH') -cne 'GRAPH') {
            throw 'Combined Graph admin consent not confirmed. No installation.'
        }
        $graphConsentConfirmed = $true
    }
    if (-not $Approve -and (Read-Host 'Confirm costs, new Entra app and Azure deployment: type INSTALL') -cne 'INSTALL') {
        throw 'Installation not confirmed.'
    }
    if (-not $PSCmdlet.ShouldProcess("$SubscriptionId/$ResourceGroupName", 'Install Entra app and Azure pilot')) { return }

    # Phase 9: build, test and package the web app before any directory or Azure object is created,
    # so a failing build or test leaves no partial installation behind.
    if ($package) {
        Write-Host "Installation package $($package.version) (created $($package.createdAt)) verified."
        $archive = Join-Path $root 'artifacts\web.zip'
    } else {
        Invoke-Npm @('ci') $root
        Invoke-Npm @('test') $root
        # Source deployments still prepare their own runtime package.
        $stage = Join-Path $temp 'package'
        $null = New-Item -ItemType Directory -Path $stage
        foreach ($name in @('package.json', 'package-lock.json', 'LICENSE', 'NOTICE', 'dist', 'public')) {
            Copy-Item -LiteralPath (Join-Path $root $name) -Destination $stage -Recurse
        }
        Remove-Item -LiteralPath (Join-Path $stage 'dist\test') -Recurse -Force
        Invoke-Npm @('ci', '--omit=dev', '--ignore-scripts') $stage
        $archive = Join-Path $temp 'app.zip'
        [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $archive)
    }
    $version = Get-ApplicationVersion $root

    # Entra app registration: found by its deterministic display name and reused only if it carries the owner tag.
    $displayName = if ($ResourceBaseName) { "CodeSigning-$ResourceBaseName-$suffix" } else { "CodeSigning-$suffix" }
    $applications = Invoke-AzJson @('ad', 'app', 'list', '--filter', "displayName eq '$displayName'")
    if (@($applications).Count -gt 1) { throw 'Multiple Entra apps with the solution name. Resolve this manually.' }
    $app = @($applications) | Select-Object -First 1
    if ($app -and (-not $app.ContainsKey('tags') -or $owner -notin $app.tags)) { throw 'Entra app name is used by a foreign app.' }
    # Single-tenant app with SPA redirects for the pilot pages, the App Service authentication callback,
    # two user app roles and the delegated scope access_as_user. Fixed GUIDs keep IDs stable on re-runs.
    $appBody = @{
        displayName = $displayName; signInAudience = 'AzureADMyOrg'; tags = @($owner)
        spa = @{ redirectUris = @("https://$appName.azurewebsites.net/pilot", "https://$appName.azurewebsites.net/silent-redirect") }
        web = @{
            redirectUris = @("https://$appName.azurewebsites.net/.auth/login/aad/callback")
            implicitGrantSettings = @{ enableIdTokenIssuance = $true; enableAccessTokenIssuance = $false }
        }
        appRoles = @(
            @{ id = '7a697c0a-924d-4b10-bce9-8bb50d38c798'; allowedMemberTypes = @('User'); displayName = 'Submitter'; description = 'Submit source code'; value = 'Submitter'; isEnabled = $true }
                        @{ id = 'c6b8851b-9457-481b-bbf0-92a1bd3a409d'; allowedMemberTypes = @('User'); displayName = 'Audit.Reader'; description = 'Read audit and submissions'; value = 'Audit.Reader'; isEnabled = $true }
        )
        api = @{
            requestedAccessTokenVersion = 2
            oauth2PermissionScopes = @(
                @{ id = 'e216b713-7d85-41cf-9dc3-3a5b42ac267f'; value = 'access_as_user'; type = 'User'; isEnabled = $true
                   adminConsentDisplayName = 'Use CodeSigning as a user'; adminConsentDescription = 'Use CodeSigning APIs as the signed-in user'
                   userConsentDisplayName = 'Use CodeSigning'; userConsentDescription = 'Use CodeSigning APIs with your assigned roles' }
            )
        }
    }
    if (-not $app) {
        $bodyFile = Write-JsonFile 'entra-create.json' $appBody
        $app = Invoke-AzJson @('rest', '--method', 'post', '--url', 'https://graph.microsoft.com/v1.0/applications', '--body', $bodyFile, '--subscription', $SubscriptionId)
    }
    $clientId = ([guid]::Parse($app.appId)).ToString()
    # The client ID saved by a previous run must still belong to the same app; otherwise stop instead of rebinding.
    if ($parameters.clientId.value -ne '00000000-0000-0000-0000-000000000000' -and $parameters.clientId.value -ne $clientId) {
        throw 'Saved Entra client ID does not match the own app.'
    }
    # The identifier URI and the self-reference to access_as_user need the client ID, so they are set in a second PATCH.
    $appBody.identifierUris = @("api://$clientId")
    $appBody.requiredResourceAccess = @(
        @{ resourceAppId = $clientId; resourceAccess = @(@{ id = 'e216b713-7d85-41cf-9dc3-3a5b42ac267f'; type = 'Scope' }) }
    )
    $bodyFile = Write-JsonFile 'entra-update.json' $appBody
    $null = Invoke-AzJson @('rest', '--method', 'patch', '--url', "https://graph.microsoft.com/v1.0/applications/$($app.id)", '--body', $bodyFile, '--subscription', $SubscriptionId)
    $principals = Invoke-AzJson @('ad', 'sp', 'list', '--filter', "appId eq '$clientId'")
    if (@($principals).Count -gt 1) { throw 'Multiple service principals found for the app.' }
    $principal = @($principals) | Select-Object -First 1
    if (-not $principal) {
        $principal = Invoke-AzJson @('ad', 'sp', 'create', '--id', $clientId)
    }
    # Until the installation is verified, only explicitly assigned principals may sign in (safe default);
    # access is opened to the group check after the readiness verification below.
    $bodyFile = Write-JsonFile 'entra-principal.json' @{ appRoleAssignmentRequired = $true }
    $null = Invoke-AzJson @('rest', '--method', 'patch', '--url', "https://graph.microsoft.com/v1.0/servicePrincipals/$($principal.id)", '--body', $bodyFile, '--subscription', $SubscriptionId)
    Write-Host "Entra app: $clientId. Groups are the authority; direct app role assignments do not replace group membership."
    # Phase 10: subscription deployment with the real client ID. Website authentication is enabled
    # separately (website-auth.bicep) once the login federation credential exists.
    $parameters.clientId.value = $clientId
    $parameters.enableWebsiteAuthentication.value = $false
    $parameterFile = Write-JsonFile 'parameters.json' @{ parameters = $parameters }

    # Re-check for network conflicts right before deploying, because a VNet may have been created meanwhile.
    $latest = @(Get-AllArmPages "$armBase/providers/Microsoft.Network/virtualNetworks?api-version=2024-07-01" $SubscriptionId)
    $normalizedLatest = @($latest | ForEach-Object { [pscustomobject]@{ id = $_.id; addressSpace = $_.properties.addressSpace } })
    if (@(Get-NetworkConflicts $NetworkCidr $normalizedLatest $ownNetworkId).Count -gt 0) {
        throw 'Network is now in use. No Azure deployment. A possibly created Entra app is kept for review.'
    }
    $deployment = Invoke-AzJson @('deployment', 'sub', 'create', '--name', "codesigning-$suffix", '--location', $Location,
        '--template-file', $templatePath, '--parameters', $parameterFile, '--subscription', $SubscriptionId)
    if ($deployment.properties.provisioningState -ne 'Succeeded') { throw 'Azure deployment did not complete successfully.' }
    # Graph app role assignments for the web app's system identity (admin consent), only if still missing.
    $appPrincipalId = ([guid]::Parse($deployment.properties.outputs.appIdentityPrincipalId.value)).ToString()
    $assignments = @(Get-AllArmPages "https://graph.microsoft.com/v1.0/servicePrincipals/$appPrincipalId/appRoleAssignments" $SubscriptionId)
    if (@($assignments | Where-Object { $_.resourceId -eq $graphApp.id -and $_.appRoleId -eq $graphRole[0].id }).Count -eq 0) {
        if (-not $graphConsentConfirmed) { throw 'Graph consent changed after preview. Run the installer again and explicitly confirm both permissions.' }
        $bodyFile = Write-JsonFile 'graph-permission.json' @{ principalId = $appPrincipalId; resourceId = $graphApp.id; appRoleId = $graphRole[0].id }
        $null = Invoke-AzJson @('rest', '--method', 'post', '--url', "https://graph.microsoft.com/v1.0/servicePrincipals/$appPrincipalId/appRoleAssignments",
            '--body', $bodyFile, '--subscription', $SubscriptionId)
    }
    if (@($assignments | Where-Object { $_.resourceId -eq $graphApp.id -and $_.appRoleId -eq $directoryRole[0].id }).Count -eq 0) {
        if (-not $graphConsentConfirmed) { throw 'Group directory consent changed after preview. Run the installer again and explicitly confirm both permissions.' }
        $bodyFile = Write-JsonFile 'graph-directory-permission.json' @{ principalId = $appPrincipalId; resourceId = $graphApp.id; appRoleId = $directoryRole[0].id }
        $null = Invoke-AzJson @('rest', '--method', 'post', '--url', "https://graph.microsoft.com/v1.0/servicePrincipals/$appPrincipalId/appRoleAssignments",
            '--body', $bodyFile, '--subscription', $SubscriptionId)
    }
    # Federated identity credential: the dedicated login identity authenticates the App Service sign-in
    # to the Entra app without a client secret. An existing credential must match exactly.
    $loginPrincipalId = ([guid]::Parse($deployment.properties.outputs.loginIdentityPrincipalId.value)).ToString()
    $credentialName = "codesigning-login-$suffix"
    $credentials = @(Get-AllArmPages "https://graph.microsoft.com/v1.0/applications/$($app.id)/federatedIdentityCredentials" $SubscriptionId)
    $credential = @($credentials | Where-Object { $_.name -eq $credentialName })
    $credentialBody = @{
        name = $credentialName
        issuer = "https://login.microsoftonline.com/$tenantId/v2.0"
        subject = $loginPrincipalId
        audiences = @('api://AzureADTokenExchange')
        description = 'Dedicated App Service authentication identity; no client secret.'
    }
    if ($credential.Count -gt 1) { throw 'Multiple login federation credentials found.' }
    if ($credential.Count -eq 1) {
        if ($credential[0].issuer -ne $credentialBody.issuer -or $credential[0].subject -ne $loginPrincipalId -or
            @($credential[0].audiences).Count -ne 1 -or $credential[0].audiences[0] -ne 'api://AzureADTokenExchange') {
            throw 'Existing login federation credential differs; no automatic takeover.'
        }
    } else {
        $bodyFile = Write-JsonFile 'entra-federation.json' $credentialBody
        $null = Invoke-AzJson @('rest', '--method', 'post', '--url', "https://graph.microsoft.com/v1.0/applications/$($app.id)/federatedIdentityCredentials",
            '--body', $bodyFile, '--subscription', $SubscriptionId)
    }
    # Phase 11: enable website login protection before the code is deployed, then deploy the ZIP package.
    $websiteDeployment = Invoke-AzJson @('deployment', 'group', 'create', '--resource-group', $ResourceGroupName,
        '--name', 'codesigning-website-auth', '--template-file', (Join-Path $root 'infra\website-auth.bicep'),
        '--parameters', "appName=$appName", "tenantId=$tenantId", "clientId=$clientId", '--subscription', $SubscriptionId)
    if ($websiteDeployment.properties.provisioningState -ne 'Succeeded') { throw 'Website login protection could not be enabled.' }
    $null = Invoke-AzJson @('webapp', 'deploy', '--name', $appName, '--resource-group', $ResourceGroupName,
        '--src-path', $archive, '--type', 'zip', '--clean', 'true', '--restart', 'true', '--track-status', 'false',
        '--timeout', '600000', '--subscription', $SubscriptionId)
    # Build the analysis image in ACR, deploy it pinned by digest, and verify it with a
    # test run before analysis is activated in the web app.
    $registryName = [string]$deployment.properties.outputs.analysisRegistryName.value
    if ($registryName -ne $names.Registry) { throw 'Unexpected analysis registry; no image publication.' }
    # Only the minimal build context is uploaded; never workspace secrets or test files.
    $context = Join-Path $temp 'worker-context'
    $null = New-Item -ItemType Directory -Path $context
    foreach ($name in @('package.json', 'package-lock.json', 'LICENSE', 'NOTICE', 'dist', 'worker', '.dockerignore')) {
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination $context -Recurse
    }
    Remove-Item -LiteralPath (Join-Path $context 'dist\test') -Recurse -Force
    . (Join-Path $PSScriptRoot 'Scanner-Versions.ps1')
    $existingAnalysis = @(Invoke-AzJson @('resource', 'list', '--resource-group', $ResourceGroupName,
        '--resource-type', 'Microsoft.App/jobs', '--name', $names.AnalysisJob, '--subscription', $SubscriptionId))
    if ($existingAnalysis.Count -gt 1) { throw 'Existing analysis worker is not unique.' }
    if ($existingAnalysis.Count -eq 1) {
        $previousAnalysis = Invoke-AzJson @('containerapp', 'job', 'show', '--name', $names.AnalysisJob,
            '--resource-group', $ResourceGroupName, '--subscription', $SubscriptionId)
        Initialize-ScannerHistory -CurrentJob $previousAnalysis -Context $context -Registry $registryName
    }
    $installedScannerVersionsPath = Join-Path $context 'worker\scanners\versions.json'
    $null = Invoke-AzJson @('acr', 'build', '--registry', $registryName, '--image', "pssa-worker:$version",
        '--file', 'worker\Dockerfile', '--no-logs', '--subscription', $SubscriptionId, $context)
    $digest = Invoke-AzJson @('acr', 'repository', 'show', '--name', $registryName, '--image', "pssa-worker:$version",
        '--query', 'digest', '--subscription', $SubscriptionId)
    if ($digest -notmatch '^sha256:[a-f0-9]{64}$') { throw 'Worker image digest cannot be verified.' }
    if ($existingAnalysis.Count -eq 1) {
        $actualImage = Invoke-AzJson @('containerapp', 'job', 'show', '--name', $names.AnalysisJob,
            '--resource-group', $ResourceGroupName, '--subscription', $SubscriptionId, '--query', 'properties.template.containers[0].image')
        if ($actualImage -cne $previousAnalysis.properties.template.containers[0].image) { throw 'Analysis worker changed during the build. Do not overwrite a parallel scanner update.' }
    }
    $workerDeployment = Invoke-AzJson @('deployment', 'group', 'create', '--resource-group', $ResourceGroupName,
        '--name', 'codesigning-analysis-ready', '--template-file', (Join-Path $root 'infra\analysis.bicep'),
        '--parameters', "location=$Location", "owner=$owner", "suffix=$suffix", "resourceBaseName=$ResourceBaseName", "storageName=$($names.Storage)",
        "vnetName=$($names.Vnet)", 'deployJob=true', "workerImage=$registryName.azurecr.io/pssa-worker@$digest",
        "foundryName=$foundryName", 'foundryDeployment=code-review',
        '--subscription', $SubscriptionId)
    if ($workerDeployment.properties.provisioningState -ne 'Succeeded') { throw 'Analysis worker could not be deployed.' }
    # Test run: poll the job execution every 10 seconds for up to 66 attempts (about 11 minutes).
    $jobName = [string]$workerDeployment.properties.outputs.jobName.value
    $execution = Invoke-AzJson @('containerapp', 'job', 'start', '--name', $jobName, '--resource-group', $ResourceGroupName,
        '--subscription', $SubscriptionId)
    $jobReady = $false
    for ($attempt = 0; $attempt -lt 66; $attempt++) {
        $history = Invoke-AzJson @('containerapp', 'job', 'execution', 'show', '--name', $jobName,
            '--job-execution-name', $execution.name, '--resource-group', $ResourceGroupName, '--subscription', $SubscriptionId)
        if ($history.properties.status -eq 'Succeeded') { $jobReady = $true; break }
        if ($history.properties.status -eq 'Failed') { throw 'Analysis worker test run failed; new analysis jobs remain disabled.' }
        Start-Sleep -Seconds 10
    }
    if (-not $jobReady) { throw 'Analysis worker test run not confirmed; new analysis jobs remain disabled.' }
    $signerContext = Join-Path $temp 'signer-context'
    $null = New-Item -ItemType Directory -Path (Join-Path $signerContext 'dist'), (Join-Path $signerContext 'test'), (Join-Path $signerContext 'dist\test')
    foreach ($name in @('package.json', 'package-lock.json', 'LICENSE', 'NOTICE', 'worker')) {
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination $signerContext -Recurse
    }
    Copy-Item -LiteralPath (Join-Path $root 'dist\src') -Destination (Join-Path $signerContext 'dist') -Recurse
    Copy-Item -LiteralPath (Join-Path $root 'dist\test\verify-authenticode.js') -Destination (Join-Path $signerContext 'dist\test')
    Copy-Item -LiteralPath (Join-Path $root 'test\authenticode.test.ps1') -Destination (Join-Path $signerContext 'test')
    $null = Invoke-AzJson @('acr', 'build', '--registry', $registryName, '--image', "signer:$version",
        '--file', 'worker\signing.Dockerfile', '--no-logs', '--subscription', $SubscriptionId, $signerContext)
    $signerDigest = Invoke-AzJson @('acr', 'repository', 'show', '--name', $registryName, '--image', "signer:$version",
        '--query', 'digest', '--subscription', $SubscriptionId)
    if ($signerDigest -notmatch '^sha256:[a-f0-9]{64}$') { throw 'Signer image digest cannot be verified.' }
    $signerDeployment = Invoke-AzJson @('deployment', 'group', 'create', '--resource-group', $ResourceGroupName,
        '--name', 'codesigning-signing', '--template-file', (Join-Path $root 'infra\signing.bicep'),
        '--parameters', "suffix=$suffix", "resourceBaseName=$ResourceBaseName", "storageName=$($names.Storage)", "vaultName=$($names.Vault)",
        "appIdentityPrincipalId=$appPrincipalId", "workerImage=$registryName.azurecr.io/signer@$signerDigest",
        'enableSigning=false', 'enableCertificateActivation=true', '--subscription', $SubscriptionId)
    if ($signerDeployment.properties.provisioningState -ne 'Succeeded') { throw 'Certificate-controlled signer could not be deployed.' }
    $signerExecution = Invoke-AzJson @('containerapp', 'job', 'start', '--name', $names.SigningJob, '--resource-group', $ResourceGroupName,
        '--subscription', $SubscriptionId)
    $signerReady = $false
    for ($attempt = 0; $attempt -lt 66; $attempt++) {
        $history = Invoke-AzJson @('containerapp', 'job', 'execution', 'show', '--name', $names.SigningJob,
            '--job-execution-name', $signerExecution.name, '--resource-group', $ResourceGroupName, '--subscription', $SubscriptionId)
        if ($history.properties.status -eq 'Succeeded') { $signerReady = $true; break }
        if ($history.properties.status -eq 'Failed') { throw 'Certificate-controlled signer verification failed.' }
        Start-Sleep -Seconds 10
    }
    if (-not $signerReady) { throw 'Certificate-controlled signer readiness not confirmed.' }
    Set-ScannerVersionProof -Job $names.SigningJob -Image "$registryName.azurecr.io/signer@$signerDigest" -Subscription $SubscriptionId -ResourceGroup $ResourceGroupName -InstallationOwner $owner
    Set-ScannerVersionProof -Job $jobName -Image "$registryName.azurecr.io/pssa-worker@$digest" -Subscription $SubscriptionId -ResourceGroup $ResourceGroupName `
        -VersionsPath $installedScannerVersionsPath -InstallationOwner $owner
    $null = Invoke-AzJson @('webapp', 'config', 'appsettings', 'set', '--name', $appName, '--resource-group', $ResourceGroupName,
        '--settings', 'ASYNC_POWERSHELL_ANALYSIS=true', '--subscription', $SubscriptionId, '--query', '[].name')
    # Administration is only switched on if the Key Vault endpoint is exactly the expected one.
    $vaultUri = [string]$deployment.properties.outputs.keyVaultUri.value
    if ($vaultUri -ne "https://$($names.Vault).vault.azure.net/") { throw 'Unexpected Key Vault endpoint. Administration remains disabled.' }
    $null = Invoke-AzJson @('webapp', 'config', 'appsettings', 'set', '--name', $appName, '--resource-group', $ResourceGroupName,
        '--settings', 'ACCESS_POLICY_ENABLED=true', "KEY_VAULT_URI=$vaultUri", 'ADMINISTRATION_ENABLED=true', 'SIGNING_AUTO_ACTIVATE=true',
        '--subscription', $SubscriptionId, '--query', '[].name')
    # Phase 12: readiness verification. /readyz must report the pilot as ready, including authorization
    # and administration; retried every 20 seconds for up to 15 minutes.
    $appUrl = "https://$appName.azurewebsites.net"
    $deadline = [DateTime]::UtcNow.AddMinutes(15)
    $ready = $false
    do {
        try {
            $health = Invoke-WebRequest "$appUrl/healthz" -TimeoutSec 15 -SkipHttpErrorCheck
            $probe = Invoke-WebRequest "$appUrl/readyz" -TimeoutSec 150 -SkipHttpErrorCheck
            if ($health.StatusCode -eq 200 -and $probe.StatusCode -eq 200) {
                $status = $probe.Content | ConvertFrom-Json -AsHashtable
                if ($status.status -eq 'pilot_ready' -and $status.mode -eq 'cloud-pilot' -and
                    $status.ContainsKey('checks') -and $status.checks.ContainsKey('authorization') -and
                    $status.checks.authorization -eq $true -and
                    $status.checks.ContainsKey('administration') -and $status.checks.administration -eq $true) { $ready = $true }
            }
        } catch {
            Write-Warning "Readiness cannot be checked yet: $($_.Exception.Message)"
        }
        if (-not $ready) {
            Write-Host 'Waiting for app start, private DNS resolution, RBAC and Foundry (readiness triggers a small AI test call).'
            Start-Sleep -Seconds 20
        }
    } while (-not $ready -and [DateTime]::UtcNow -lt $deadline)
    if (-not $ready) {
        # Safety rollback: an unverified administration area is switched off again.
        $null = Invoke-AzJson @('webapp', 'config', 'appsettings', 'set', '--name', $appName, '--resource-group', $ResourceGroupName,
            '--settings', 'ADMINISTRATION_ENABLED=false', '--subscription', $SubscriptionId, '--query', '[].name')
        throw "Resources/code deployed, but pilot not verified. Check the logs and $appUrl/readyz. No success message."
    }
    # Verified: lift the assignment requirement so that access is controlled by the group check in the app.
    $bodyFile = Write-JsonFile 'entra-group-access.json' @{ appRoleAssignmentRequired = $false }
    $null = Invoke-AzJson @('rest', '--method', 'patch', '--url', "https://graph.microsoft.com/v1.0/servicePrincipals/$($principal.id)",
        '--body', $bodyFile, '--subscription', $SubscriptionId)
    # Login protection check: every page and API path must redirect anonymous browsers (302) either to the
    # local App Service login (/.auth/login/aad) or to the tenant's Entra authorize endpoint for this app.
    Set-CodesigningBranding -SubscriptionId $SubscriptionId -WebAppName $appName -BackgroundImagePath $BackgroundImagePath -LogoIconPath $LogoIconPath
    foreach ($path in @('/', '/pilot', '/check-in', '/approvals', '/audit', '/admin', '/pilot-config', '/pilot.js', '/styles.css', '/yeti-logo.png', '/branding/background', '/silent-redirect', '/api/audit')) {
        $redirectErrors = @()
        $anonymous = Invoke-WebRequest "$appUrl$path" -TimeoutSec 30 -MaximumRedirection 0 -SkipHttpErrorCheck `
            -UserAgent 'Mozilla/5.0' -Headers @{ Accept = 'text/html' } `
            -ErrorAction SilentlyContinue -ErrorVariable redirectErrors
        foreach ($redirectError in $redirectErrors) {
            # The expected 302 surfaces as MaximumRedirectExceeded; any other error is real.
            if ($redirectError.FullyQualifiedErrorId -ne 'MaximumRedirectExceeded,Microsoft.PowerShell.Commands.InvokeWebRequestCommand') {
                throw $redirectError
            }
        }
        if (-not $anonymous -or [int]$anonymous.StatusCode -ne 302 -or -not $anonymous.Headers.Location) {
            throw "Anonymous access to $path is not redirected to the Entra login."
        }
        $redirectUri = [uri]::new([uri]$appUrl, [string]$anonymous.Headers.Location[0])
        $localLogin = $redirectUri.Host -eq ([uri]$appUrl).Host -and $redirectUri.AbsolutePath -eq '/.auth/login/aad'
        $query = [System.Web.HttpUtility]::ParseQueryString($redirectUri.Query)
        $tenantLogin = $redirectUri.Host -eq 'login.microsoftonline.com' -and
            $redirectUri.AbsolutePath -eq "/$tenantId/oauth2/v2.0/authorize" -and
            $query['client_id'] -eq $clientId -and $query['response_type'] -eq 'code id_token' -and
            $query['redirect_uri'] -eq "$appUrl/.auth/login/aad/callback"
        if ($redirectUri.Scheme -ne 'https' -or (-not $localLogin -and -not $tenantLogin)) {
            throw "Anonymous access to $path has an unexpected redirect target."
        }
    }
    Write-Host "Cloud pilot verified: $appUrl/pilot"
    Write-Host "Resource group: $ResourceGroupName; private network: $NetworkCidr; Entra app: $clientId"
    Write-Host 'Afterwards, test direct and nested members as well as non-members and Authenticator sign-in interactively. Signing remains locked.'
    Write-Host 'Optional Exchange Online setup: run scripts\Setup-Email.ps1 separately with an Entra/Exchange administrator.'
    Write-Host ".\scripts\Setup-Email.ps1 -SubscriptionId '$SubscriptionId' -ResourceGroupName '$ResourceGroupName'"
    Write-Host 'Prompts for sender and approver email addresses, then permission consent. Afterwards configure both addresses in Administration > General > E-Mail.'
} catch {
    # Partial results are kept on purpose: automatic deletion could remove resources or directory objects
    # that are still needed or that belong to a previous successful installation.
    Write-Error "Installation failed: $($_.Exception.Message). Partial results are NOT deleted automatically; review them before retrying."
    throw
} finally {
    # Always remove the temporary folder (generated templates, parameter files, request bodies and packages).
    if ($temp -and (Test-Path -LiteralPath $temp)) {
        Remove-Item -LiteralPath $temp -Recurse -Force -WhatIf:$false
    }
}

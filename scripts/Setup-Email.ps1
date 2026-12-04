#Requires -Version 7.4

<#
.SYNOPSIS
Sets up Exchange Online with a sender address and an approver recipient address.
.DESCRIPTION
Configures Exchange Online only and publishes the verified sender on the signer resource.
It does not configure SMTP or activate application email delivery.
Run from the repository root or the extracted installation package.

Workflow:
0. Check Azure CLI and ExchangeOnlineManagement 3.5.0 or later, then import the module.
   Missing prerequisites stop setup before Azure discovery, sign-in or input prompts.
   They are reported through the host error UI without a source/stack block; exit code is 1.
1. Discover enabled Azure Public Cloud subscriptions and resource groups bearing this
   solution's CodeSigningOwner tag. A candidate must contain the exact expected signer job.
   Tagged Azure-managed infrastructure groups without that job are not installations.
2. Resolve a single installation automatically. If several real installations remain,
   stop and require SubscriptionId and ResourceGroupName; never guess or offer a selection.
   If SubscriptionId was omitted, display the detected subscription and resource group and
   require Yes before continuing. Enter, No or any other answer aborts without changes.
3. Ask for the sender unless supplied as a parameter. Validate its syntax immediately;
   warn and repeat an invalid interactive input, but terminate for an invalid parameter.
   Verify the Exchange connection's TenantID against Azure, then immediately check its accepted
   domain and any existing recipient's primary address/type. An unaccepted domain is a clean red error (exit 1).
   Before Exchange queries, check that the required read/verification commands are available.
   Missing commands stop setup with a clean red permissions/session diagnostic (exit code 1).
   Check Get-OrganizationConfig.IsDehydrated. If True, require the explicit
   EnableOrganizationCustomization switch before further prompts or identity/Graph reads.
4. Only after the sender passes Exchange validation, ask for the approver address if missing.
   Both addresses must be single ASCII email addresses without display names.
   Read AZURE_CLIENT_ID and ENTRA_TENANT_ID from the actual signer job. Match the client ID
   to exactly one attached managed identity and verify its principal against Microsoft Graph.
5. Inspect existing Exchange scopes and assignments.
   Display the planned changes and require the confirmation token EMAIL, unless -Approve
   explicitly provides consent. -WhatIf performs the reads and authentication but no writes.
   Before consent or any writes, verify only the creation/activation commands actually needed.
6. If explicitly requested and required, enable tenant-wide Exchange organization customization
   once with Confirm:$false and ErrorAction Stop. Verify IsDehydrated is False before proceeding.
   Create a shared sender mailbox if absent, or reuse an existing shared/user mailbox with
   that exact primary address. Register the signer in Exchange and grant Application Mail.Send
   through a scope restricted to the sender mailbox's immutable directory object ID.
   Grant Microsoft Graph User.Read.All for notification recipient/approver profile lookup.
7. Verify the one-mailbox scope and authorization, test exclusion of another mailbox if one
   exists, and verify the profile-read grant. Publish the sender and identity-bound setup
   record as signer job tags; verify the saved record. Only then can the web UI select EXO.

The approver address is syntax-checked only. It is not looked up in Exchange, assigned
permissions, or used to create/modify a mailbox. It may identify an existing recipient or
distribution list. The recipient is entered in Administration; the EXO sender is read-only
there and can only be set by this setup. SMTP senders remain configurable in the web UI.

Compatible existing objects are reused without renaming or converting mailboxes.
Conflicting identities, scopes or broad mail grants stop setup; they are never overwritten
or revoked automatically. After a write attempt, errors warn about possible partial objects/grants
that are retained for review. Read-only validation failures do not produce this warning.
The script never grants tenant-wide Mail.Send, sends email, creates credentials, installs
prerequisites, changes the Azure CLI default subscription, or changes signing behavior.
.PARAMETER SubscriptionId
Optional Azure subscription GUID used to restrict discovery without changing the CLI default.
If omitted, searches all signed-in, enabled Azure Public Cloud subscriptions.
The single detected subscription/resource group must then be confirmed with Y or Yes,
including with -Approve and -WhatIf. Pass SubscriptionId explicitly to omit this prompt.
.PARAMETER ResourceGroupName
Optional installed solution resource group used to restrict discovery.
Specify together with SubscriptionId if multiple actual installations are found.
The resource group still requires a valid ownership tag and its expected signer job.
A missing group or one without a recognized installation is reported as a clean red error
with the requested target and correction instructions (exit code 1, no changes).
.PARAMETER SenderAddress
Primary email address of the shared mailbox to create, or of an existing shared/user mailbox.
Prompted for if omitted, except with -Approve. Leading/trailing whitespace is removed and
the address is lowercased. The domain must already be accepted in the selected Exchange tenant.
Aliases, contacts and distribution groups cannot be used as the sender.
Syntax is checked immediately, including DNS labels and the 64-character local-part limit.
Invalid interactive input is requested again; an invalid parameter terminates setup.
After Exchange sign-in, the accepted domain and any existing mailbox's primary address/type
are checked immediately, before the approver prompt or signer identity/Graph reads.
An unaccepted domain stops setup with a clean error and exit code 1.
A valid unused address can still create a shared mailbox.
.PARAMETER ApproverAddress
Existing approver recipient or distribution address, syntax-checked but not resolved in Exchange.
Prompted for if omitted, except with -Approve. Normalized in the same way as SenderAddress.
The interactive prompt appears only after the sender passes Exchange validation.
An explicitly supplied value is syntax-checked early, without prompting.
Printed in the final manual configuration instructions only; receives no permissions.
.PARAMETER Approve
Explicitly consents to mailbox creation, scoped Exchange authorization, tenant-wide
Microsoft Graph User.Read.All and publishing the verified sender on the signer resource.
Replaces only the EMAIL confirmation, not other safety checks.
Requires an unambiguous target and both addresses as parameters; missing addresses cause an error.
Does not bypass confirmation of an automatically discovered target: pass SubscriptionId
explicitly as well to avoid that prompt.
Exchange sign-in/MFA can still require interaction. Does not override -WhatIf or -Confirm.
Does not authorize organization customization without -EnableOrganizationCustomization.
.PARAMETER EnableOrganizationCustomization
Explicitly authorizes the one-time tenant-wide change that enables custom Exchange permission
settings. Required only when Get-OrganizationConfig reports IsDehydrated=True.
The switch alone does not grant application access or send email.
Activation runs only after all preflight checks and EMAIL consent (or -Approve), and is covered
by the script's ShouldProcess confirmation. The underlying command uses -Confirm:$false, so it
does not prompt a second time. -WhatIf never enables it. Already enabled tenants are unchanged.
If activation is not yet confirmed, setup stops before mailbox or permission writes; check
IsDehydrated and allow propagation before rerunning. The activation command is never retried.
.INPUTS
None. This script does not accept pipeline input.
.OUTPUTS
None. Progress, planned changes and manual follow-up instructions are written to the host.
Verbose output includes technical identity and scope identifiers, never access tokens.
.EXAMPLE
.\scripts\Setup-Email.ps1
Check prerequisites, discover and confirm one installation, ask for the sender and sign in
to Exchange to validate it, then ask for the approver and request explicit consent.
No application email settings are saved or activated.
.EXAMPLE
.\scripts\Setup-Email.ps1 -SenderAddress codesigning@example.com -ApproverAddress approvers@example.com -WhatIf
Preview the complete setup without creating mailboxes, scopes or permission assignments.
Azure/Graph read permissions and an Exchange sign-in are still required.
.EXAMPLE
.\scripts\Setup-Email.ps1 -SubscriptionId '<GUID>' -ResourceGroupName RG-Codesigning -SenderAddress codesigning@example.com -ApproverAddress approvers@example.com -Approve
Select an installation explicitly and consent to the documented changes without an EMAIL prompt.
.EXAMPLE
.\scripts\Setup-Email.ps1 -SubscriptionId '<GUID>' -ResourceGroupName RG-Codesigning -SenderAddress codesigning@example.com -ApproverAddress approvers@example.com -Approve -EnableOrganizationCustomization
Also explicitly authorize enabling custom Exchange permission settings tenant-wide if required.
The command is skipped if IsDehydrated is already False. Add -WhatIf to preview without changes.
.EXAMPLE
Get-Help .\scripts\Setup-Email.ps1 -Full
Display prerequisites, parameters, examples, permissions and troubleshooting information.
.NOTES
Prerequisites:
- PowerShell 7.4 or later and Azure CLI, already signed in with az login.
- Read access to candidate resource groups, resource inventories, signer jobs and identities.
- Microsoft.Resources/tags/write on the signer job to publish the verified setup record
  (for example Tag Contributor at that resource, in addition to the required read access).
- ExchangeOnlineManagement 3.5.0 or later. Install it separately if needed:
  Install-Module ExchangeOnlineManagement -MinimumVersion 3.5.0 -Scope CurrentUser
- An Exchange Online tenant with the sender's accepted domain already configured.
  The script does not purchase licenses or create domains/DNS records.
- Exchange administrator privileges sufficient for mailbox and Application RBAC management
  (Organization Management or equivalent delegated roles).
- Exchange organization customization must be enabled (IsDehydrated is False), or an administrator
  must explicitly authorize the script to enable it with -EnableOrganizationCustomization.
  Neither EMAIL consent nor -Approve alone authorizes this tenant-wide change.
- The Azure CLI account must be able to read Graph service principals/application grants and
  consent to User.Read.All (for example, an active Privileged Role Administrator).
  Azure Owner/Contributor or Exchange administrator privileges alone do not provide this consent.

Security and recovery:
- Exchange Application Mail.Send is restricted to exactly one mailbox. User.Read.All is a
  separate, tenant-wide profile-read permission, not a mailbox-reading permission.
- Existing Entra mail permissions would act additively to Exchange RBAC; broad mail grants
  are rejected instead of being silently retained or removed.
- Use a dedicated PowerShell process when existing Exchange connections are ambiguous,
  prefixed, disconnected, or target another tenant. Only a connection opened here is closed.
- A nonterminating setup outcome is not evidence that an email was delivered. This script
  sends no test message. Errors terminate setup, and partial objects/grants are preserved.
- If mailbox creation or permission propagation is unconfirmed, inspect existing objects
  before retrying. Do not create duplicates or broaden permissions to bypass a failed check.
- Exchange authorization caches can take 30 minutes to two hours to propagate.

Troubleshooting:
- No installation found: check Azure login, read permissions, target parameters, ownership
  tags and existence of the expected signer job. Use -Verbose to see skipped tagged groups.
- Explicit resource group rejected: the error distinguishes a group not found in the searched
  subscription(s) from an existing group without the solution's ownership tag and signer job.
  Correct ResourceGroupName/SubscriptionId; no address prompts, Exchange sign-in or changes occur.
- Multiple installations found: the error lists actual candidates; specify both target
  parameters. Tagged managed infrastructure groups without a signer job are ignored.
- Missing/old EXO module or Azure CLI: the startup check lists missing prerequisites before
  discovery or input prompts as clean error messages with installation instructions (exit code 1).
  Install them separately and rerun; nothing is installed automatically.
- Detected target declined: rerun with the intended SubscriptionId and ResourceGroupName.
- Sender domain/alias error: use the exact primary address in an accepted Exchange domain.
- Exchange tenant verification uses TenantID from Get-ConnectionInformation, not optional
  Get-OrganizationConfig properties. A missing or mismatched TenantID stops setup before changes.
- Broken/disconnected or prefixed Exchange connection: setup reports the actual state or
  prefix in red without a source/stack block (exit code 1). TokenStatus=Active does not
  make a Broken connection usable. Run the printed targeted Disconnect-ExchangeOnline
  command, then rerun setup to sign in again, or use a new PowerShell window.
  Existing connections are never disconnected automatically.
- Connected, but required Exchange commands missing: the session may lack active Exchange
  administrator/RBAC permissions or may have been restricted with Connect-ExchangeOnline
  -CommandName. Setup lists missing commands in red without a source/stack block (exit 1).
  Activate the required role (including PIM if applicable), reconnect in a new PowerShell
  window without command filtering, and rerun. Azure Owner/Contributor and
  -EnableOrganizationCustomization do not grant Exchange administration permissions.
  No permissions are granted automatically; unused creation commands are not required.
- Organization customization not enabled: Exchange still uses shared default settings for these
  permission objects. Rerun with -EnableOrganizationCustomization to authorize tenant-specific
  settings, or have an administrator enable them separately. This does not itself grant app access.
  Existing partial mailboxes/service principals are reused if compatible.
- Activation requested but not confirmed: check (Get-OrganizationConfig).IsDehydrated and allow
  propagation before rerunning; do not blindly repeat activation. No mailbox or permission writes
  are attempted until False is confirmed.
- Mailbox prepopulation warnings can indicate replication delay. Mailbox creation is attempted
  only once; subsequent reads wait for visibility. Do not delete/recreate a mailbox to bypass replication.
- Exchange cmdlets use ErrorAction Stop. A failed operation stops immediately; later scopes,
  assignments and Graph grants are not attempted, and the original error is retained.
- Conflicting grant/scope or failed authorization: review existing tenant/Exchange objects
  manually; rerunning does not change incompatible objects or roll back earlier writes.

After success, reload Administration > General > E-Mail, choose Exchange Online, verify the
read-only sender, enter the recipient, send a test email and explicitly save. Notifications remain disabled or
otherwise unchanged until application settings are saved separately.
.LINK
https://learn.microsoft.com/exchange/permissions-exo/application-rbac
.LINK
https://learn.microsoft.com/graph/permissions-reference#userreadall
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidatePattern('^[a-fA-F0-9-]{36}$')][string]$SubscriptionId,
    [ValidatePattern('^[\w().-]{1,90}(?<!\.)$')][string]$ResourceGroupName,
    [string]$SenderAddress,
    [string]$ApproverAddress,
    [switch]$Approve,
    [switch]$EnableOrganizationCustomization
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Azure-ResourceNames.ps1')
. (Join-Path $PSScriptRoot 'Installation-Package.ps1')
$root = Split-Path $PSScriptRoot -Parent
if (Test-InstallationPackage $root) { $null = Assert-InstallationPackage $root }

<#
.SYNOPSIS
Runs Azure CLI with JSON output; terminates on CLI failure rather than treating it as no resources.
#>
function Invoke-AzJson {
    param([string[]]$Arguments)
    $result = & az @Arguments --only-show-errors --output json
    if ($LASTEXITCODE) { throw "Azure CLI failed: az $($Arguments[0..([Math]::Min(2, $Arguments.Length - 1))] -join ' ')" }
    if ($result) { return ($result -join "`n") | ConvertFrom-Json -AsHashtable }
}
<#
.SYNOPSIS
Calls Microsoft Graph v1.0 using the verified tenant token; rejects other origins and paths.
.DESCRIPTION
Reads are GET requests. The only caller issuing POST grants the documented User.Read.All role.
#>
function Invoke-EmailGraph {
    param([string]$Uri, [ValidateSet('Get', 'Post')][string]$Method = 'Get', [hashtable]$Body)
    if (!$Uri.StartsWith('https://graph.microsoft.com/v1.0/', [StringComparison]::Ordinal)) { throw 'Unexpected Graph origin/path.' }
    $parameters = @{ Uri=$Uri; Method=$Method; Headers=$graphHeaders; TimeoutSec=60 }
    if ($Body) { $parameters.Body = $Body | ConvertTo-Json -Depth 10; $parameters.ContentType = 'application/json' }
    return (Invoke-WebRequest @parameters).Content | ConvertFrom-Json -AsHashtable
}
<#
.SYNOPSIS
Enumerates a Graph collection, validating every pagination URL and rejecting repeated links.
#>
function Get-EmailGraphCollection {
    param([string]$Uri)
    $seen = [Collections.Generic.HashSet[string]]::new()
    while ($Uri) {
        if (!$seen.Add($Uri)) { throw 'Repeated Graph pagination link.' }
        $page = Invoke-EmailGraph $Uri
        $page.value
        $Uri = $page['@odata.nextLink']
    }
}
<#
.SYNOPSIS
Prompts when allowed, then normalizes and validates a single ASCII email address.
.DESCRIPTION
ParameterName identifies invalid or missing input. With -Approve, missing input must fail
instead of blocking an unattended invocation with an unexpected prompt.
#>
function Read-EmailAddress {
    param([string]$Address, [string]$ParameterName, [string]$Prompt)
    if (!$Address -and $Approve) { throw "$ParameterName is required with -Approve." }
    $interactive = !$Address
    do {
        if ($interactive) { $Address = Read-Host $Prompt }
        $Address = $Address.Trim().ToLowerInvariant()
        $parsed = $null
        if ($Address.Length -gt 254 -or $Address -notmatch "^[A-Za-z0-9!#`$%&'*+/=?^_``{|}~-]+(?:\.[A-Za-z0-9!#`$%&'*+/=?^_``{|}~-]+)*@[A-Za-z0-9.-]+$" -or
            ![Net.Mail.MailAddress]::TryCreate($Address, [ref]$parsed) -or $parsed.Address -cne $Address -or
            $parsed.User.Length -gt 64 -or $parsed.Host -notmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$') {
            $message = "${ParameterName}: Provide a single ASCII email address without a display name, with valid DNS labels and at most 64 characters before @."
            if (!$interactive) { throw $message }
            Write-Warning $message
            continue
        }
        return $Address
    } while ($true)
}
<#
.SYNOPSIS
Requires an existing shared/user mailbox with the exact sender primary address and a directory ID.
#>
function Assert-EmailMailbox {
    param($Mailbox)
    if (!$Mailbox -or $Mailbox.RecipientTypeDetails -notin @('SharedMailbox', 'UserMailbox') -or
        [string]$Mailbox.PrimarySmtpAddress -ine $SenderAddress) {
        throw 'Sender must be the primary SMTP address of a shared/user mailbox; aliases, contacts and groups are not accepted.'
    }
    $null = [guid]::Parse([string]$Mailbox.ExternalDirectoryObjectId)
}
<#
.SYNOPSIS
Verifies a reusable scope targets exactly the selected mailbox's immutable directory object ID.
.DESCRIPTION
Rejects other filters, exclusive/root-restricted scopes, and unexpected actual scope membership.
An absent scope is permitted before creation; an existing scope is never retargeted.
#>
function Assert-EmailScope {
    param($Scope, $Mailbox)
    if (!$Scope) { return }
    if (!$Mailbox) { throw 'Existing notification scope has no matching mailbox. Review it manually; no scope is retargeted.' }
    $expectedFilter = "ExternalDirectoryObjectId -eq '$($Mailbox.ExternalDirectoryObjectId)'"
    if (($Scope.RecipientFilter -replace '[()\s]', '') -ine ($expectedFilter -replace '[()\s]', '') -or
        $Scope.Exclusive -or $Scope.RecipientRoot) { throw 'Existing notification scope differs; it will not be overwritten.' }
    $members = @(Get-Recipient -Filter $Scope.RecipientFilter -ResultSize Unlimited -ErrorAction Stop)
    if ($members.Count -ne 1 -or $members[0].ExternalDirectoryObjectId -ne $Mailbox.ExternalDirectoryObjectId) {
        throw 'Notification scope must resolve to exactly the selected mailbox.'
    }
}
<#
.SYNOPSIS
Checks the signer's effective Exchange send authorization matches the expected one-mailbox scope.
.DESCRIPTION
InScope must be true for the sender and false for the optional second-mailbox isolation check.
#>
function Assert-EmailAuthorization {
    param([string]$Address, [bool]$InScope)
    $authorization = @(Test-ServicePrincipalAuthorization -Identity $principalId -Resource $Address -ErrorAction Stop)
    if ($authorization.Count -ne 1 -or $authorization[0].RoleName -ne 'Application Mail.Send' -or
        [string]$authorization[0].AllowedResourceScope -ne $scopeName -or
        $authorization[0].ScopeType -ne 'CustomRecipientScope' -or $authorization[0].InScope -ne $InScope) {
        throw "Exchange authorization not confirmed for $Address. Review assignments; rerun setup after propagation."
    }
}

<#
.SYNOPSIS
Stops before changes if the Exchange session cannot expose commands needed for this run.
#>
function Assert-EmailExchangeCommands {
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$CommandNames)
    $missing = @(
        foreach ($name in $CommandNames) {
            if (!(Get-Command -Name $name -ErrorAction SilentlyContinue)) { $name }
        }
    )
    if ($missing.Count) {
        $Host.UI.WriteErrorLine("$($PSStyle.Foreground.Red)Exchange Online is connected, but required setup commands are unavailable: $($missing -join ', ').`nUse an account with active Exchange administration permissions (Organization Management or equivalent delegated Exchange RBAC permissions). If using PIM, activate the required role first. Azure subscription Owner/Contributor and -EnableOrganizationCustomization do not grant Exchange administration permissions.`nAfter activating or correcting permissions, reconnect in a new PowerShell window and rerun setup. Also ensure the connection was not restricted with Connect-ExchangeOnline -CommandName.`nNo mailbox or permission changes were made by this run.$($PSStyle.Reset)")
        exit 1
    }
}

Write-Host 'Automated-Code signer exchange online mail configuration. Exchange administrator privileges required'
Write-Host 'The Azure installation and signer identity are discovered automatically. This script does not configure SMTP.'
$missingPrerequisites = @(
    if (!(Get-Command az -ErrorAction SilentlyContinue)) { "Azure CLI missing.`nInstall Azure CLI and sign in with az login." }
    if (!(Get-Module -ListAvailable ExchangeOnlineManagement | Where-Object { $_.Version -ge [version]'3.5.0' })) {
        "Exchange PowerShell module missing or outdated.`nInstall-Module ExchangeOnlineManagement -MinimumVersion 3.5.0 -Scope CurrentUser"
    }
)
if ($missingPrerequisites.Count) {
    # The host error UI avoids source-location formatting while retaining the console error color.
    $Host.UI.WriteErrorLine($missingPrerequisites -join "`n`n")
    exit 1
}
Import-Module ExchangeOnlineManagement -MinimumVersion 3.5.0 -ErrorAction Stop
if ($SubscriptionId) {
    $SubscriptionId = ([guid]::Parse($SubscriptionId)).ToString()
    $subscriptions = @(Invoke-AzJson @('account', 'show', '--subscription', $SubscriptionId))
} else { $subscriptions = @(Invoke-AzJson @('account', 'list', '--all')) }
$requestedGroupFound = $false
$targets = @(
    foreach ($subscription in $subscriptions) {
        $cloud = $subscription['environmentName'] ?? $subscription['cloudName']
        if ($subscription.state -ne 'Enabled' -or $cloud -ne 'AzureCloud') { continue }
        $groups = @(Invoke-AzJson @('group', 'list', '--subscription', $subscription.id))
        foreach ($group in $groups) {
            if ($ResourceGroupName -and $group.name -ine $ResourceGroupName) { continue }
            if ($ResourceGroupName) { $requestedGroupFound = $true }
            if ($group['tags'] -and $group.tags['CodeSigningOwner'] -cmatch '^codesigning-[a-f0-9]{12}$') {
                $candidateOwner = $group.tags['CodeSigningOwner']
                $candidateNames = Get-AzureResourceNames -Suffix $candidateOwner.Substring('codesigning-'.Length) -BaseName ([string]$group.tags['CodeSigningBaseName'])
                $expectedId = "/subscriptions/$($subscription.id)/resourceGroups/$($group.name)/providers/Microsoft.App/jobs/$($candidateNames.SigningJob)"
                $jobs = @(Invoke-AzJson @('resource', 'list', '--resource-group', $group.name,
                    '--resource-type', 'Microsoft.App/jobs', '--subscription', $subscription.id))
                $signers = @($jobs | Where-Object { $_['id'] -ieq $expectedId -and $_['name'] -ieq $candidateNames.SigningJob })
                if (!$signers.Count) {
                    Write-Verbose "Skipping tagged resource group '$($group.name)': expected signer job '$($candidateNames.SigningJob)' is absent."
                    continue
                }
                if ($signers.Count -ne 1) { throw "Expected signer job is ambiguous in resource group '$($group.name)'." }
                @{ subscription=$subscription; group=$group; names=$candidateNames }
            }
        }
    }
)
if (!$targets.Count -and $ResourceGroupName) {
    $location = if ($SubscriptionId) { "subscription '$SubscriptionId'" } else { 'the signed-in enabled Azure Public Cloud subscriptions' }
    $message = if (!$requestedGroupFound) {
        "Resource group '$ResourceGroupName' was not found in $location.`nCheck -ResourceGroupName and -SubscriptionId, then rerun setup."
    } else {
        "Resource group '$ResourceGroupName' was found in $location, but it does not contain a recognized code-signing installation.`nUse the resource group where this solution is installed (with its ownership tag and signer job)."
    }
    $Host.UI.WriteErrorLine("$($PSStyle.Foreground.Red)$message`nNo changes were made.$($PSStyle.Reset)")
    exit 1
}
if (!$targets.Count) { throw 'No installed code-signing resource group with the expected signer job found. Check parameters, az login and read permissions.' }
if ($targets.Count -gt 1) {
    $candidates = ($targets | ForEach-Object { "$($_.subscription.id)/$($_.group.name)" }) -join ', '
    throw "Multiple installations found. Specify both SubscriptionId and ResourceGroupName. Candidates: $candidates"
}
$target = $targets[0]
Write-Host "Detected subscription: $($target.subscription.name) ($($target.subscription.id))."
Write-Host "Detected resource group: $($target.group.name)."
if (!$SubscriptionId -and (Read-Host 'Use the detected subscription and resource group? [y/N]').Trim() -notin @('y', 'yes')) {
    throw 'Detected Azure target was not approved. Rerun with SubscriptionId and ResourceGroupName to select the intended installation.'
}
$SubscriptionId = $target.subscription.id
$ResourceGroupName = $target.group.name
$tenantId = ([guid]::Parse($target.subscription.tenantId)).ToString()
$SenderAddress = Read-EmailAddress $SenderAddress 'SenderAddress' 'Sender email address (EXO sending mailbox)'
if ($ApproverAddress -or $Approve) {
    $ApproverAddress = Read-EmailAddress $ApproverAddress 'ApproverAddress' 'Approver email address (existing recipient or distribution list)'
}
$parsedAddress = [Net.Mail.MailAddress]::new($SenderAddress)
$connections = @(Get-ConnectionInformation -ErrorAction Stop)
if ($connections.Count -gt 1) {
    throw 'Use a dedicated PowerShell process: existing Exchange connection(s) do not unambiguously target this tenant.'
}
$ownConnectionId = $null
$changesStarted = $false
$customizationAttempted = $false
try {
    if (!$connections.Count) {
        Connect-ExchangeOnline -AzureADAuthorizationEndpointUri "https://login.microsoftonline.com/$tenantId" -ShowBanner:$false -ErrorAction Stop
        $connections = @(Get-ConnectionInformation -ErrorAction Stop)
        if ($connections.Count -ne 1) { throw 'Could not identify the new Exchange connection.' }
        $ownConnectionId = $connections[0].ConnectionId
    }
    $connection = $connections[0]
    if (!$connection.PSObject.Properties['TenantID'] -or [string]::IsNullOrWhiteSpace([string]$connection.TenantID)) {
        throw "Exchange connection does not report a TenantID. Cannot verify Azure tenant '$tenantId'. Use a dedicated PowerShell process and reconnect. No mailbox or permissions changed."
    }
    if ($connection.TenantID -ne $tenantId) {
        throw "Exchange tenant '$($connection.TenantID)' differs from the Azure subscription tenant '$tenantId'. Use a dedicated PowerShell process and sign in to the correct Exchange tenant. No mailbox or permissions changed."
    }
    $connectionState = if ($connection.PSObject.Properties['State']) { [string]$connection.State } else { '(missing)' }
    $modulePrefix = if ($connection.PSObject.Properties['ModulePrefix']) { [string]$connection.ModulePrefix } else { '' }
    if ($connectionState -ne 'Connected' -or $modulePrefix) {
        $reason = if ($connectionState -ne 'Connected') {
            "The existing Exchange Online connection is not usable (State: '$connectionState'). An active token does not mean the connection is working."
        } else {
            "The existing Exchange Online connection uses the command prefix '$modulePrefix'. Setup requires the standard, unprefixed Exchange commands."
        }
        $recovery = 'Close this PowerShell window and rerun setup in a new PowerShell window.'
        if (!$ownConnectionId -and $connection.PSObject.Properties['ConnectionId']) {
            $connectionGuid = [guid]::Empty
            if ([guid]::TryParse([string]$connection.ConnectionId, [ref]$connectionGuid)) {
                $recovery = "To reconnect in this window, first run:`n  Disconnect-ExchangeOnline -ConnectionId '$connectionGuid' -Confirm:`$false`nThen rerun Setup-Email.ps1; it will ask you to sign in again. Alternatively, rerun setup in a new PowerShell window.`nThe existing connection was not disconnected automatically."
            }
        }
        $Host.UI.WriteErrorLine("$($PSStyle.Foreground.Red)$reason`n$recovery`nNo mailbox or permission changes were made.$($PSStyle.Reset)")
        exit 1
    }
    Assert-EmailExchangeCommands @('Get-AcceptedDomain', 'Get-Recipient', 'Get-OrganizationConfig',
        'Get-ManagementScope', 'Get-ServicePrincipal', 'Get-ManagementRoleAssignment', 'Test-ServicePrincipalAuthorization')
    if (!(Get-AcceptedDomain -ErrorAction Stop | Where-Object { [string]$_.DomainName -ieq $parsedAddress.Host })) {
        $Host.UI.WriteErrorLine("$($PSStyle.Foreground.Red)Sender address '$SenderAddress' is not valid for this Exchange tenant.`nDomain '$($parsedAddress.Host)' is not an accepted Exchange domain. Rerun setup with a sender in an accepted domain.`nNo mailbox or permission changes were made.$($PSStyle.Reset)")
        exit 1
    }
    $mailboxFilter = "EmailAddresses -eq 'smtp:$($SenderAddress.Replace("'", "''"))'"
    $mailboxes = @(Get-Recipient -Filter $mailboxFilter -ResultSize 2 -ErrorAction Stop)
    if ($mailboxes.Count -gt 1) { throw 'Sender address is ambiguous.' }
    $mailbox = if ($mailboxes.Count) { $mailboxes[0] } else { $null }
    if ($mailbox) { Assert-EmailMailbox $mailbox }
    $organizations = @(Get-OrganizationConfig -ErrorAction Stop)
    if ($organizations.Count -ne 1 -or !$organizations[0].PSObject.Properties['IsDehydrated'] -or
        $organizations[0].IsDehydrated -isnot [bool]) {
        $Host.UI.WriteErrorLine("$($PSStyle.Foreground.Red)Could not verify Exchange Online organization customization for tenant '$tenantId': Get-OrganizationConfig did not return one organization with a Boolean IsDehydrated value.`nCheck Get-OrganizationConfig | Select-Object IsDehydrated and Exchange administrator permissions before rerunning setup. No mailbox or permission changes were made by this run.$($PSStyle.Reset)")
        exit 1
    }
    $needsOrganizationCustomization = $organizations[0].IsDehydrated
    if ($needsOrganizationCustomization -and !$EnableOrganizationCustomization) {
        $Host.UI.WriteErrorLine("$($PSStyle.Foreground.Red)Exchange cannot yet create the custom permissions needed to restrict this application to the sender mailbox in tenant '$tenantId'.`nFor these settings, the tenant still uses Microsoft's shared default configuration (IsDehydrated=True). Enabling organization customization allows tenant-specific permission settings; it does not itself grant this application access or send email.`nRerun setup with -EnableOrganizationCustomization to explicitly authorize this one-time tenant-wide change, or ask your Exchange administrator to enable it separately. -Approve alone does not authorize it.`nNo mailbox or permission changes were made by this run.$($PSStyle.Reset)")
        exit 1
    }
    if (!$ApproverAddress) {
        $ApproverAddress = Read-EmailAddress $ApproverAddress 'ApproverAddress' 'Approver email address (existing recipient or distribution list)'
    }
    $owner = $target.group.tags.CodeSigningOwner
    $names = $target.names
    $resourceGroupId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName"
    $armRoot = "https://management.azure.com$resourceGroupId"
    $job = Invoke-AzJson @('rest', '--method', 'get', '--url',
        "$armRoot/providers/Microsoft.App/jobs/$($names.SigningJob)?api-version=2025-01-01", '--subscription', $SubscriptionId)
    if ($job['id'] -ine "$resourceGroupId/providers/Microsoft.App/jobs/$($names.SigningJob)" -or
        ($job['tags'] -and $job.tags.ContainsKey('CodeSigningOwner') -and $job.tags['CodeSigningOwner'] -cne $owner) -or
        $job.properties.template.containers.Count -ne 1) {
        throw 'Signer job ownership or container configuration could not be verified.'
    }
    $environment = $job.properties.template.containers[0].env
    $client = @($environment | Where-Object { $_.name -eq 'AZURE_CLIENT_ID' })
    $tenant = @($environment | Where-Object { $_.name -eq 'ENTRA_TENANT_ID' })
    if ($client.Count -ne 1 -or !$client[0]['value'] -or $tenant.Count -ne 1 -or $tenant[0]['value'] -ne $tenantId) {
        throw 'Signer AZURE_CLIENT_ID/ENTRA_TENANT_ID is missing or ambiguous.'
    }
    $clientId = ([guid]::Parse($client[0].value)).ToString()
    if (!$job.identity['userAssignedIdentities']) { throw 'Signer has no attached user-assigned managed identity.' }
    $identities = @(
        foreach ($id in $job.identity.userAssignedIdentities.Keys) {
            $identity = Invoke-AzJson @('rest', '--method', 'get', '--url',
                "https://management.azure.com${id}?api-version=2023-01-31", '--subscription', $SubscriptionId)
            if ($identity.properties.clientId -eq $clientId -and $identity.properties.tenantId -eq $tenantId) { $identity }
        }
    )
    if ($identities.Count -ne 1) { throw 'Exactly one attached managed identity must match the running signer client ID.' }
    $principalId = ([guid]::Parse($identities[0].properties.principalId)).ToString()
    $token = Invoke-AzJson @('account', 'get-access-token', '--resource', 'https://graph.microsoft.com/', '--subscription', $SubscriptionId)
    $graphHeaders = @{ Authorization="Bearer $($token.accessToken)" }
    $graphRoot = 'https://graph.microsoft.com/v1.0'
    $principal = Invoke-EmailGraph "$graphRoot/servicePrincipals/${principalId}?`$select=id,appId,servicePrincipalType"
    if ($principal.id -ne $principalId -or $principal.appId -ne $clientId -or $principal.servicePrincipalType -ne 'ManagedIdentity') {
        throw 'Microsoft Graph does not confirm the signer managed identity.'
    }
    $graph = @(Get-EmailGraphCollection "$graphRoot/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles")
    if ($graph.Count -ne 1) { throw 'Microsoft Graph service principal is not unique.' }
    $graph = $graph[0]
    $profileRole = @($graph.appRoles | Where-Object { $_.value -eq 'User.Read.All' -and $_.isEnabled -and 'Application' -in $_.allowedMemberTypes })
    if ($profileRole.Count -ne 1) { throw 'Required User.Read.All application role not found.' }
    $grants = @(Get-EmailGraphCollection "$graphRoot/servicePrincipals/$principalId/appRoleAssignments")
    foreach ($resourceId in @($grants | ForEach-Object { $_.resourceId } | Select-Object -Unique)) {
        $resource = if ($resourceId -eq $graph.id) { $graph } else { Invoke-EmailGraph "$graphRoot/servicePrincipals/${resourceId}?`$select=appId,appRoles" }
        foreach ($grant in @($grants | Where-Object { $_.resourceId -eq $resourceId })) {
            $role = @($resource.appRoles | Where-Object { $_.id -eq $grant.appRoleId })
            if ($role.Count -ne 1) { throw 'An existing application grant cannot be verified.' }
            if (($resourceId -eq $graph.id -and $role[0].value -like 'Mail.*') -or
                ($resourceId -ne $graph.id -and $resource.appId -eq '00000002-0000-0ff1-ce00-000000000000' -and
                    $role[0].value -in @('full_access_as_app', 'SMTP.SendAsApp', 'Exchange.ManageAsApp'))) {
                throw "Existing unscoped mail grant $($role[0].value) conflicts with mailbox isolation. Review/revoke it manually; nothing is removed automatically."
            }
        }
    }
    $hasProfileRole = @($grants | Where-Object { $_.resourceId -eq $graph.id -and $_.appRoleId -eq $profileRole[0].id }).Count -gt 0
    $scopeName = "CodeSigning-Mail-$principalId"
    $assignmentName = "CodeSigning-MailSend-$principalId"
    $scopes = @(Get-ManagementScope -ErrorAction Stop | Where-Object { $_.Name -eq $scopeName })
    if ($scopes.Count -gt 1) { throw 'Notification scope name is ambiguous.' }
    $scope = if ($scopes.Count) { $scopes[0] } else { $null }
    Assert-EmailScope $scope $mailbox
    $exoPrincipals = @(Get-ServicePrincipal -ErrorAction Stop | Where-Object { $_.ObjectId -eq $principalId -or $_.AppId -eq $clientId })
    if ($exoPrincipals.Count -gt 1 -or ($exoPrincipals.Count -eq 1 -and
        ($exoPrincipals[0].ObjectId -ne $principalId -or $exoPrincipals[0].AppId -ne $clientId))) {
        throw 'Conflicting Exchange service principal; nothing is overwritten.'
    }
    $allAssignments = @(Get-ManagementRoleAssignment -ErrorAction Stop)
    $namedAssignment = @($allAssignments | Where-Object { $_.Name -eq $assignmentName })
    $assignments = @($allAssignments | Where-Object { $_.RoleAssigneeName -eq $principalId })
    if ($assignments.Count -gt 1 -or $namedAssignment.Count -ne $assignments.Count -or
        ($assignments.Count -and ($assignments[0].Name -ne $assignmentName -or
            [string]$assignments[0].Role -ne 'Application Mail.Send' -or !$scope -or !$exoPrincipals.Count))) {
        throw 'Existing Exchange assignments conflict with single-mailbox setup. Review them manually.'
    }
    if ($assignments.Count) { Assert-EmailAuthorization $SenderAddress $true }
    Write-Verbose "Tenant: $tenantId; subscription: $SubscriptionId; signer: $($names.SigningJob); identity: $($identities[0].name)"
    Write-Verbose "Client ID: $clientId; principal/object ID: $principalId; scope: $scopeName"
    Write-Host "Sender: $SenderAddress"
    Write-Host "Approver: $ApproverAddress (recipient only; no mailbox or permissions will be created for this address)."
    Write-Host 'Planned changes: create the sender mailbox if needed; authorize the signer to send only from that mailbox.'
    Write-Host 'Also required: Microsoft Graph User.Read.All to read user profiles across the tenant.'
    Write-Host 'After verification: publish the sender and signer identity in Azure signer job tags so the web UI can offer Exchange Online.'
    Write-Host 'Regular application email settings remain unchanged. No email will be sent.'
    $operation = 'Configure notification mailbox and signer permissions'
    if ($needsOrganizationCustomization) {
        Write-Host "Also explicitly requested: enable custom Exchange permission settings for the entire tenant '$tenantId' before creating mailbox permissions."
        $operation = "Enable tenant-wide Exchange organization customization for '$tenantId' and configure notification mailbox and signer permissions"
    }
    if ($WhatIfPreference) { $null = $PSCmdlet.ShouldProcess($SenderAddress, $operation); return }
    $writeCommands = @(
        if ($needsOrganizationCustomization) { 'Enable-OrganizationCustomization' }
        if (!$mailbox) { 'New-Mailbox' }
        if (!$exoPrincipals.Count) { 'New-ServicePrincipal' }
        if (!$scope) { 'New-ManagementScope' }
        if (!$assignments.Count) { 'New-ManagementRoleAssignment' }
    )
    Assert-EmailExchangeCommands $writeCommands
    if (!$Approve -and (Read-Host 'Type EMAIL to approve the Exchange and profile-read permissions') -cne 'EMAIL') { throw 'Email setup not approved.' }
    if (!$PSCmdlet.ShouldProcess($SenderAddress, $operation)) { return }
    if ($needsOrganizationCustomization) {
        $customizationAttempted = $true
        $null = Enable-OrganizationCustomization -Confirm:$false -ErrorAction Stop
        $organizations = @(Get-OrganizationConfig -ErrorAction Stop)
        if ($organizations.Count -ne 1 -or !$organizations[0].PSObject.Properties['IsDehydrated'] -or
            $organizations[0].IsDehydrated -isnot [bool] -or $organizations[0].IsDehydrated) {
            $Host.UI.WriteErrorLine("$($PSStyle.Foreground.Red)Exchange organization customization was requested for tenant '$tenantId', but completion could not yet be verified.`nCheck (Get-OrganizationConfig).IsDehydrated; it must be False. Allow propagation before rerunning setup, and do not blindly repeat activation.`nNo mailbox or permission changes were made by this run.$($PSStyle.Reset)")
            exit 1
        }
        Write-Host 'Custom Exchange permission settings are now enabled. Continuing email setup.'
    }
    if (!$mailbox) {
        $suffix = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($SenderAddress))).Substring(0, 12).ToLowerInvariant()
        $changesStarted = $true
        $null = New-Mailbox -Shared -Name "CodeSigning-$suffix" -DisplayName 'Code signing notifications' -Alias "cs-$suffix" -PrimarySmtpAddress $SenderAddress -ErrorAction Stop
        $deadline = [DateTime]::UtcNow.AddMinutes(5)
        do {
            $mailboxes = @(Get-Recipient -Filter $mailboxFilter -ResultSize 2 -ErrorAction Stop)
            if ($mailboxes.Count -eq 1) { $mailbox = $mailboxes[0]; break }
            if ($mailboxes.Count -gt 1) { throw 'New sender address is ambiguous.' }
            Start-Sleep -Seconds 10
        } while ([DateTime]::UtcNow -lt $deadline)
        if (!$mailbox) { throw 'Mailbox creation not confirmed yet. Review existing objects before rerunning; do not create a duplicate.' }
        Assert-EmailMailbox $mailbox
    }
    if (!$exoPrincipals.Count) {
        $changesStarted = $true
        $null = New-ServicePrincipal -AppId $clientId -ObjectId $principalId -DisplayName "Code signing signer $principalId" -ErrorAction Stop
    }
    if (!$scope) {
        $changesStarted = $true
        $null = New-ManagementScope -Name $scopeName -RecipientRestrictionFilter "ExternalDirectoryObjectId -eq '$($mailbox.ExternalDirectoryObjectId)'" -ErrorAction Stop
        $scope = Get-ManagementScope -Identity $scopeName -ErrorAction Stop
        if (!$scope) { throw 'New Exchange permission scope is not visible yet. Review existing objects and allow replication before rerunning; no role assignment was attempted.' }
    }
    Assert-EmailScope $scope $mailbox
    if (!$assignments.Count) {
        $changesStarted = $true
        $null = New-ManagementRoleAssignment -Name $assignmentName -Role 'Application Mail.Send' -App $principalId -CustomResourceScope $scopeName -ErrorAction Stop
    }
    Assert-EmailAuthorization $SenderAddress $true
    $others = @(Get-Recipient -Filter "ExternalDirectoryObjectId -ne '$($mailbox.ExternalDirectoryObjectId)' -and (RecipientTypeDetails -eq 'UserMailbox' -or RecipientTypeDetails -eq 'SharedMailbox')" -ResultSize 1 -ErrorAction Stop)
    if ($others.Count) { Assert-EmailAuthorization ([string]$others[0].PrimarySmtpAddress) $false }
    else { Write-Warning 'No second mailbox available for the negative authorization test; exact one-object scope membership was verified.' }
    if (!$hasProfileRole) {
        $changesStarted = $true
        $null = Invoke-EmailGraph "$graphRoot/servicePrincipals/$($graph.id)/appRoleAssignedTo" -Method Post -Body @{
            principalId=$principalId; resourceId=$graph.id; appRoleId=$profileRole[0].id
        }
    }
    $deadline = [DateTime]::UtcNow.AddMinutes(2)
    do {
        $verified = @(Get-EmailGraphCollection "$graphRoot/servicePrincipals/$principalId/appRoleAssignments" |
            Where-Object { $_.resourceId -eq $graph.id -and $_.appRoleId -eq $profileRole[0].id })
        if ($verified.Count -gt 0) { break }
        # Directory replication can lag; retry only the read, never the grant POST.
        Start-Sleep -Seconds 5
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($verified.Count -ne 1) { throw 'User.Read.All grant not confirmed. Review existing assignments before rerunning.' }
    $preparation = @{
        CodeSigningEmailVersion = '1'
        CodeSigningEmailSender = $SenderAddress
        CodeSigningEmailClientId = $clientId
        CodeSigningEmailPrincipalId = $principalId
        CodeSigningEmailMailboxId = ([guid]::Parse($mailbox.ExternalDirectoryObjectId)).ToString()
        CodeSigningEmailVerifiedAt = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    }
    $tagArguments = @('tag', 'update', '--resource-id', $job.id, '--operation', 'Merge', '--tags')
    $tagArguments += @($preparation.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
    $tagArguments += @('--subscription', $SubscriptionId)
    $changesStarted = $true
    try { $published = Invoke-AzJson $tagArguments }
    catch { throw "Exchange permissions were verified, but publishing the sender for the web UI failed. Check Microsoft.Resources/tags/write on signer job '$($names.SigningJob)' and rerun setup. Existing grants are retained. $($_.Exception.Message)" }
    if (!$published['properties'] -or !$published.properties['tags']) {
        throw 'Exchange setup record publication was not confirmed. Check signer job tags and rerun setup; regular email settings were not changed.'
    }
    foreach ($key in $preparation.Keys) {
        $publishedValue = $published.properties.tags[$key]
        # ConvertFrom-Json can interpret ISO tag strings as DateTime.
        if ($key -eq 'CodeSigningEmailVerifiedAt' -and $publishedValue -is [DateTime]) {
            $publishedValue = $publishedValue.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        }
        if ($publishedValue -cne $preparation[$key]) {
            throw 'Exchange setup record publication was not confirmed. Check signer job tags and rerun setup; regular email settings were not changed.'
        }
    }
    Write-Host 'EXO setup verified. Application settings have NOT been saved or activated.'
    Write-Host 'Verified EXO sender published. In Administration > General > E-Mail, reload settings; Exchange Online is now selectable.'
    Write-Host 'Allow 30 minutes to two hours for Exchange caches, then configure:'
    Write-Host '  Delivery provider: Exchange Online'
    Write-Host "  Sender address: $SenderAddress (read-only in the web UI; change through this setup only)"
    Write-Host "  Approver email address: $ApproverAddress"
    Write-Host 'Send a test email there, then explicitly save the application settings.'
    Write-Host 'Finally sign or reject a new check-in and verify delivery and the authenticated download link.'
} catch {
    if ($changesStarted) { Write-Warning 'Email setup did not complete. Partial objects/grants may remain; review them before rerunning.' }
    elseif ($customizationAttempted) { Write-Warning 'Exchange organization customization may have changed. Check IsDehydrated before retrying; no mailbox or permission writes were attempted.' }
    throw
} finally {
    if ($ownConnectionId) { Disconnect-ExchangeOnline -ConnectionId $ownConnectionId -Confirm:$false -ErrorAction Stop }
}

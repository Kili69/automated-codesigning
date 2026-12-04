#Requires -Version 7.4

<#
.SYNOPSIS
Updates an existing Yeti code signer installation in Azure (signer job, web app and analysis job).

.DESCRIPTION
Builds and tests the current working tree and rolls out the selected components of an existing
installation created by scripts/install-codesigning.ps1. The recommended way is to run the copy in the
installation package (installationpackage\scripts\Update-Azure.ps1, created with every commit by
scripts/build-package.mjs); it rolls out exactly the packaged, tested build:

    - Signer:   container image of the signing job (Container Apps job job-signing-*)
    - Web:      ZIP package of the web app (App Service app-*)
    - Analysis: container image of the PowerShell analysis job (Container Apps job job-pssa-*)

The script uses the saved CodeSigningBaseName tag and the stable installation identifier to find
the exact resource names. Legacy installations without this tag retain name-pattern discovery:
web app app-cs-*, Container Registry crcs*, analysis job job-pssa-* and signing job job-signing-*.
Each name or pattern must match at most once; otherwise the update is aborted. The analysis job timeout is set to
3600 seconds for full-file analysis. Other infrastructure, identities, role assignments,
app settings, network and stored data stay unchanged. Use scripts/install-codesigning.ps1
for first-time installations and for any infrastructure change.

The script runs in these phases:

    1. Tool and sign-in checks (az; Node.js 24+ and npm only for source builds; active Azure CLI sign-in,
       existing resource group)
    2. Resource discovery and plan output (component, target resource and current image/package)
    3. Started from installationpackage\scripts: verify the package against package-manifest.json,
       including its prebuilt web ZIP; no source checkout, Node.js or npm is needed.
       Started from the repository: npm ci, npm test (or only npm run build with -SkipTests).
    4. Version check of the built application (dist/src/version.js)
    5. Confirmation (-WhatIf ends here; without -Approve the token UPDATE must be typed)
    6. Image builds with az acr build in the existing registry from minimal build contexts,
       using the Dockerfile inside each context so generated scanner-history layers are retained,
       plus use of the prebuilt web ZIP (source mode builds its own ZIP)
    7. Rollout in the mandatory order Signer -> Web -> Analysis. All components parse shared data
       with strict schemas, so no older component may ever see data that only a newer version
       writes.
    8. Verification: each job is updated to the immutable image digest and must complete a test
       execution with the new image; the web app must serve exactly the tested package (SHA256
       hash of the active package), report readiness and reject anonymous access.
    9. Automatic rollback: if the verification of a component fails, that component is restored
       to its previous image or package and the script stops.

With -BuildImagesOnly the script only builds the job images and prints their digests; jobs and the
web app are not changed.

.PARAMETER SubscriptionId
GUID of the target Azure subscription. Default: the active subscription of the Azure CLI
(az account show).

.PARAMETER ResourceGroupName
Name of the existing resource group of the installation. Default: RG-Codesigning.

.PARAMETER Components
Components to roll out. Allowed: Signer, Web, Analysis (one or more). Default: all three.
Components that are not installed are skipped with a warning when this parameter is omitted;
when it is passed explicitly, a missing component aborts the update. The rollout order is always
Signer -> Web -> Analysis, independent of the order given here.

.PARAMETER JobTimeoutMinutes
Maximum time in minutes to wait for a successful job execution with the new image before the
previous image is restored. Default: 12. Allowed: 5 to 60.

.PARAMETER WebTimeoutMinutes
Maximum time in minutes to wait for the web app to report readiness after the deployment before
the previous package is restored. Default: 15. Allowed: 5 to 60.

.PARAMETER SkipTests
Skips npm test and only runs npm run build in source mode. Default: off. Ignored in package
mode, which never builds or runs source tests and always verifies the package hashes.

.PARAMETER BuildImagesOnly
Only builds the images of the selected job components (Signer, Analysis) in the existing registry
and prints their digests, without changing jobs or the web app. Web is ignored in this mode.
Default: off. Used for the initial provisioning of the signing service (see README).

.PARAMETER Approve
Replaces the interactive confirmation token UPDATE for unattended runs. Default: off.

.EXAMPLE
PS> .\scripts\Update-Azure.ps1 -WhatIf

Preview only: runs the checks, shows the plan and verifies the package/version. Source mode also
builds/tests locally. Stops before any image build or Azure change.

.EXAMPLE
PS> .\scripts\Update-Azure.ps1

Full update of all installed components in RG-Codesigning of the active subscription; asks for the
confirmation token UPDATE.

.EXAMPLE
PS> .\scripts\Update-Azure.ps1 -SubscriptionId '<GUID>' -Components Web

Updates only the web app package in the given subscription.

.EXAMPLE
PS> .\scripts\Update-Azure.ps1 -ResourceGroupName RD-CodeSigning -Approve

Unattended update of all installed components in the resource group RD-CodeSigning.

.EXAMPLE
PS> .\scripts\Update-Azure.ps1 -BuildImagesOnly -Components Signer

Only builds the signer image in the existing registry and prints its digest; no job is changed.

.NOTES
AUTHOR        Andreas Lucas
OWNER         Andreas Lucas
CREATED       2026-11-10
LASTMODIFIED  2026-11-11
REQUIREMENTS  PowerShell 7.4 or later; Azure CLI signed in with az login;
              Node.js 24 or later and npm only when running from the source repository;
              an existing installation created by scripts/install-codesigning.ps1; permissions to build
              in the Azure Container Registry and to update the web app and Container Apps jobs in
              the resource group.

-WhatIf verifies packages (or builds/tests sources) but changes nothing in Azure and builds no images.
-Approve only replaces the interactive token UPDATE; it does not skip any verification.
ACR builds and the live update cause costs and short interruptions.
Jobs are updated to an immutable image digest, never to a mutable tag.
Partial results of a failed rollout are not undone for components that were already verified;
only the failing component is rolled back.

These fields are kept under .NOTES because PowerShell comment-based help does not know keywords such
as .AUTHOR; an unknown keyword would make Get-Help ignore the whole help block.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$SubscriptionId,
    [string]$ResourceGroupName = 'RG-Codesigning',
    [ValidateSet('Signer', 'Web', 'Analysis')][string[]]$Components = @('Signer', 'Web', 'Analysis'),
    [ValidateRange(5, 60)][int]$JobTimeoutMinutes = 12,
    [ValidateRange(5, 60)][int]$WebTimeoutMinutes = 15,
    [switch]$SkipTests,
    [switch]$BuildImagesOnly,
    [switch]$Approve
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
# Package mode support (installationpackage/ created by scripts/build-package.mjs).
. (Join-Path $PSScriptRoot 'Installation-Package.ps1')
. (Join-Path $PSScriptRoot 'Azure-ResourceNames.ps1')
# The Azure CLI is a Python program; force UTF-8 so non-ASCII output does not break JSON parsing.
$env:PYTHONIOENCODING = 'utf-8'
# Working directory for build contexts, packages and backups; created later and always removed in the finally block.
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
Returns the single resource matching a name pattern, or fails.
.DESCRIPTION
More than one match always aborts the update, because the target would be ambiguous. No match
aborts as well unless -Optional is set, in which case $null is returned (component not installed).
.OUTPUTS
The matching resource (hashtable with name and type) or $null.
#>
function Get-Single {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Items, [Parameter(Mandatory)][string]$Description, [switch]$Optional)
    if ($Items.Count -gt 1) { throw "Multiple $Description found in $ResourceGroupName; update aborted." }
    if ($Items.Count -eq 0) {
        if ($Optional) { return $null }
        throw "$Description not found in $ResourceGroupName. Run the initial installation with scripts/install-codesigning.ps1."
    }
    return $Items[0]
}

<#
.SYNOPSIS
Creates a minimal build or package directory from selected repository paths.
.DESCRIPTION
Creates $Target and copies every key of $Entries (path relative to the repository root) to the
value of the entry (path relative to $Target). Only the listed files and folders end up in the
context, which keeps ACR uploads small and prevents unrelated files from entering images.
#>
function Copy-Context {
    param([Parameter(Mandatory)][string]$Target, [Parameter(Mandatory)][hashtable]$Entries)
    $null = New-Item -ItemType Directory -Path $Target
    foreach ($source in $Entries.Keys) {
        $destination = Join-Path $Target $Entries[$source]
        $null = New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force
        Copy-Item -LiteralPath (Join-Path $root $source) -Destination $destination -Recurse
    }
}

<#
.SYNOPSIS
Builds a container image in Azure Container Registry and returns its immutable digest reference.
.DESCRIPTION
Runs az acr build for $Context with the given Dockerfile and tags the image as
<Repository>:<Version>. Afterwards the digest of that tag is read and validated.
.OUTPUTS
System.String in the form <registry>.azurecr.io/<repository>@sha256:<digest>.
#>
function Publish-Image {
    param([Parameter(Mandatory)][string]$Registry, [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Context, [Parameter(Mandatory)][string]$Dockerfile)
    Write-Host "Building $Repository`:$Version in $Registry (this can take a few minutes) ..."
    $contextDockerfile = Join-Path $Context $Dockerfile
    # --no-logs: build logs are not streamed, because log streaming can fail on Windows consoles with
    # encoding errors even when the build succeeds; success is judged by the exit code and the digest check below.
    $null = Invoke-AzJson @('acr', 'build', '--registry', $Registry, '--image', "$Repository`:$Version",
        '--file', $contextDockerfile, '--no-logs', '--subscription', $SubscriptionId, $Context)
    $digest = Invoke-AzJson @('acr', 'repository', 'show', '--name', $Registry, '--image', "$Repository`:$Version",
        '--query', 'digest', '--subscription', $SubscriptionId)
    if ($digest -notmatch '^sha256:[a-f0-9]{64}$') { throw "Image digest for $Repository could not be verified." }
    return "$Registry.azurecr.io/$Repository@$digest"
}

<#
.SYNOPSIS
Returns the container image currently configured for a Container Apps job.
.OUTPUTS
System.String (image reference of the first container).
#>
function Get-JobImage {
    param([Parameter(Mandatory)][string]$Job)
    return [string](Invoke-AzJson @('containerapp', 'job', 'show', '--name', $Job, '--resource-group', $ResourceGroupName,
        '--query', 'properties.template.containers[0].image', '--subscription', $SubscriptionId))
}

<#
.SYNOPSIS
Sets the container image of a Container Apps job and verifies the change.
.DESCRIPTION
Submits the update without the CLI's long-running poller, then verifies provisioning state,
image and timeout with a bounded backend-read loop.
#>
function Set-JobImage {
    param([Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Image,
        [int]$ReplicaTimeout = 0)
    $arguments = @('containerapp', 'job', 'update', '--name', $Job, '--resource-group', $ResourceGroupName,
        '--image', $Image, '--subscription', $SubscriptionId, '--no-wait')
    if ($ReplicaTimeout -gt 0) { $arguments += @('--replica-timeout', [string]$ReplicaTimeout) }
    $null = Invoke-AzJson $arguments
    $deadline = [DateTime]::UtcNow.AddMinutes([math]::Min($JobTimeoutMinutes, 5))
    do {
        $actual = Invoke-AzJson @('containerapp', 'job', 'show', '--name', $Job, '--resource-group', $ResourceGroupName,
            '--query', '{state:properties.provisioningState,image:properties.template.containers[0].image,timeout:properties.configuration.replicaTimeout}',
            '--subscription', $SubscriptionId)
        if ($actual.state -in @('Failed', 'Canceled')) { throw "Job $Job update failed: $($actual.state)." }
        if ($actual.state -eq 'Succeeded' -and $actual.image -eq $Image) {
            if ($ReplicaTimeout -gt 0 -and [int]$actual.timeout -ne $ReplicaTimeout) { throw "Job $Job does not use the expected replica timeout." }
            return
        }
        Start-Sleep -Seconds 10
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Job $Job image/provisioning state could not be confirmed within five minutes."
}

<#
.SYNOPSIS
Rolls a Container Apps job to a new image, verifies it and rolls back on failure.
.DESCRIPTION
Remembers the current image, sets the new image and then polls the job executions every 20 seconds
for up to $JobTimeoutMinutes. Only executions that use the new image and started after the update
count. Manual jobs get a one-off execution with signing disabled. Event jobs get a default-template
execution so an empty queue cannot stall verification. Other configuration remains unchanged.
A failed execution or a timeout restores the previous image.
#>
function Update-Job {
    param([Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Image, [int]$ReplicaTimeout = 0,
        [string]$ExpectedImage)
    $previous = Get-JobImage $Job
    if ($ExpectedImage -and $previous -cne $ExpectedImage) { throw 'Worker changed while images were being built. Reload the plan; do not overwrite a parallel scanner update.' }
    $previousTimeout = if ($ReplicaTimeout -gt 0) {
        [int](Invoke-AzJson @('containerapp', 'job', 'show', '--name', $Job, '--resource-group', $ResourceGroupName,
            '--query', 'properties.configuration.replicaTimeout', '--subscription', $SubscriptionId))
    } else { 0 }
    Write-Host "Job $Job`: $previous -> $Image"
    $updatedAt = [DateTime]::UtcNow
    try {
        Set-JobImage $Job $Image -ReplicaTimeout $ReplicaTimeout
        $trigger = Invoke-AzJson @('containerapp', 'job', 'show', '--name', $Job, '--resource-group', $ResourceGroupName,
            '--query', 'properties.configuration.triggerType', '--subscription', $SubscriptionId)
        if ($trigger -eq 'Manual') {
            $template = Invoke-AzJson @('containerapp', 'job', 'show', '--name', $Job, '--resource-group', $ResourceGroupName,
                '--query', 'properties.template', '--subscription', $SubscriptionId)
            foreach ($container in $template.containers) {
                $container.env = @($container.env | Where-Object { $_.name -notin @('SIGNING_ENABLED', 'SIGNING_AUTO_ACTIVATE') }) +
                    @(@{ name = 'SIGNING_ENABLED'; value = 'false' }, @{ name = 'SIGNING_AUTO_ACTIVATE'; value = 'false' })
            }
            $verification = Join-Path ([IO.Path]::GetTempPath()) "codesigning-job-verification-$([guid]::NewGuid().ToString('N')).json"
            try {
                $template | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $verification -Encoding utf8
                $null = Invoke-AzJson @('containerapp', 'job', 'start', '--name', $Job, '--resource-group', $ResourceGroupName,
                    '--yaml', $verification, '--no-wait', '--subscription', $SubscriptionId)
            } finally { if (Test-Path -LiteralPath $verification) { Remove-Item -LiteralPath $verification -Force } }
        } elseif ($trigger -eq 'Event') {
            $null = Invoke-AzJson @('containerapp', 'job', 'start', '--name', $Job, '--resource-group', $ResourceGroupName,
                '--no-wait', '--subscription', $SubscriptionId)
        }
        $deadline = [DateTime]::UtcNow.AddMinutes($JobTimeoutMinutes)
        do {
            Start-Sleep -Seconds 20
            $runs = @(Invoke-AzJson @('containerapp', 'job', 'execution', 'list', '--name', $Job, '--resource-group', $ResourceGroupName,
                '--subscription', $SubscriptionId, '--query',
                '[].{name:name,status:properties.status,start:properties.startTime,image:properties.template.containers[0].image}'))
            # Ignore executions of the old image and executions started before the update (5 s tolerance for clock skew).
            $fresh = @($runs | Where-Object { $_.image -eq $Image -and $_.start -and ([DateTime]$_.start).ToUniversalTime() -gt $updatedAt.AddSeconds(-5) })
            if ($fresh | Where-Object { $_.status -eq 'Failed' }) { throw "Execution of $Job with the new image failed." }
            $success = $fresh | Where-Object { $_.status -eq 'Succeeded' } | Select-Object -First 1
            if ($success) { Write-Host "Job $Job verified: $($success.name) succeeded."; return }
        } while ([DateTime]::UtcNow -lt $deadline)
        throw "No successful execution of $Job within $JobTimeoutMinutes minutes."
    } catch {
        # Rollback: restore the previous image so the job keeps working, then report the original error.
        Write-Warning "Restoring previous image for $Job`: $previous"
        Set-JobImage $Job $previous -ReplicaTimeout $previousTimeout
        throw
    }
}

<#
.SYNOPSIS
Returns HTTP headers for the Kudu (SCM) API of the web app.
.DESCRIPTION
Requests an Azure Resource Manager access token from the signed-in Azure CLI and returns it as a
Bearer authorization header. No publishing credentials are used.
.OUTPUTS
Hashtable with the Authorization header.
#>
function Get-ScmHeaders {
    $token = Invoke-AzJson @('account', 'get-access-token', '--resource', 'https://management.azure.com/', '--query', 'accessToken', '--subscription', $SubscriptionId)
    return @{ Authorization = "Bearer $token" }
}

<#
.SYNOPSIS
Downloads the currently active ZIP package of the web app.
.DESCRIPTION
Reads the package name from SitePackages/packagename.txt via the Kudu VFS API, validates it and
downloads the package to $Target.
.OUTPUTS
System.String (file name of the active package).
#>
function Get-ActivePackage {
    param([Parameter(Mandatory)][string]$Scm, [Parameter(Mandatory)][string]$Target)
    $headers = Get-ScmHeaders
    $name = ([string](Invoke-RestMethod "$Scm/api/vfs/data/SitePackages/packagename.txt" -Headers $headers `
        -HttpVersion 1.1 -ConnectionTimeoutSeconds 30 -OperationTimeoutSeconds 60)).Trim()
    # Validate the name before using it in a URL so that no path traversal or query injection is possible.
    if ($name -notmatch '^[A-Za-z0-9._-]+\.zip$') { throw 'Active web package could not be determined.' }
    Invoke-WebRequest "$Scm/api/vfs/data/SitePackages/$name" -Headers $headers -OutFile $Target `
        -HttpVersion 1.1 -ConnectionTimeoutSeconds 30 -OperationTimeoutSeconds 180
    $zip = [IO.Compression.ZipFile]::OpenRead($Target)
    try { if ($zip.Entries.Count -eq 0) { throw 'Active web package is empty.' } }
    finally { $zip.Dispose() }
    return $name
}

<#
.SYNOPSIS
Waits until the web app reports readiness.
.DESCRIPTION
Polls <Url>/readyz every 20 seconds for up to $WebTimeoutMinutes. The app is ready when it answers
HTTP 200 with status pilot_ready. Transient errors (for example during the restart) only produce
a warning. Throws on timeout.
#>
function Wait-WebReady {
    param([Parameter(Mandatory)][string]$Url)
    $deadline = [DateTime]::UtcNow.AddMinutes($WebTimeoutMinutes)
    do {
        Start-Sleep -Seconds 20
        try {
            $probe = Invoke-WebRequest "$Url/readyz" -TimeoutSec 150 -SkipHttpErrorCheck
            if ($probe.StatusCode -eq 200 -and ($probe.Content | ConvertFrom-Json).status -eq 'pilot_ready') { return }
        } catch { Write-Warning "Readiness cannot be checked yet: $($_.Exception.Message)" }
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Web app not ready within $WebTimeoutMinutes minutes."
}

<#
.SYNOPSIS
Deploys a ZIP package to the web app.
.DESCRIPTION
Runs az webapp deploy with --clean and --restart. Status tracking by the CLI is disabled because
readiness is verified separately by Wait-WebReady.
#>
function Publish-Web {
    param([Parameter(Mandatory)][string]$App, [Parameter(Mandatory)][string]$Archive)
    $null = Invoke-AzJson @('webapp', 'deploy', '--name', $App, '--resource-group', $ResourceGroupName, '--src-path', $Archive,
        '--type', 'zip', '--clean', 'true', '--restart', 'true', '--track-status', 'false', '--timeout', '600000', '--subscription', $SubscriptionId)
}

<#
.SYNOPSIS
Deploys a new web package, verifies it and rolls back on failure.
.DESCRIPTION
Backs up the currently active package, deploys $Archive and waits for readiness. Then it checks
that the active package has exactly the SHA256 hash of the tested package and that the protected
paths /check-in, /approvals and /api/check-ins reject anonymous requests (302, 401 or 403).
On any failure the backed-up package is deployed again and the error is rethrown.
#>
function Update-Web {
    param([Parameter(Mandatory)][string]$App, [Parameter(Mandatory)][string]$Archive)
    $scm = "https://$App.scm.azurewebsites.net"
    $url = "https://$App.azurewebsites.net"
    $backup = Join-Path $temp 'web-backup.zip'
    $previous = Get-ActivePackage $scm $backup
    Write-Host "Web package backed up: $previous"
    $expected = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash
    try {
        Publish-Web $App $Archive
        Wait-WebReady $url
        $active = Join-Path $temp 'web-active.zip'
        $name = Get-ActivePackage $scm $active
        if ((Get-FileHash -LiteralPath $active -Algorithm SHA256).Hash -ne $expected) { throw "Active package $name does not match the tested package." }
        # Browser-like requests without sign-in must be redirected or rejected, never served.
        foreach ($path in @('/check-in', '/approvals', '/api/check-ins')) {
            $anonymous = Invoke-WebRequest "$url$path" -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction SilentlyContinue `
                -Headers @{ Accept = 'text/html' } -UserAgent 'Mozilla/5.0'
            if (-not $anonymous -or [int]$anonymous.StatusCode -notin @(302, 401, 403)) { throw "Anonymous access to $path is not protected." }
        }
        Write-Host "Web verified: package $name, SHA256 $expected."
    } catch {
        # Rollback: redeploy the backed-up package, then report the original error.
        Write-Warning "Restoring previous web package: $previous"
        Publish-Web $App $backup
        throw
    }
}

try {
    # Phase 1: tool and sign-in checks.
    $package = $null
    if (Test-InstallationPackage $root) { $package = Assert-InstallationPackage $root }
    $tools = @('az')
    if (-not $package) { $tools += @('node', 'npm') }
    foreach ($tool in $tools) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool not found. See README for prerequisites." }
    }
    if (-not $package) {
        $nodeVersion = & node --version
        if ($LASTEXITCODE -ne 0 -or $nodeVersion -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 24) {
            throw 'Node.js 24 or later is required for source builds.'
        }
    }
    $account = Invoke-AzJson @('account', 'show')
    if (-not $account) { throw 'Not signed in to Azure. Run az login first.' }
    if (-not $SubscriptionId) { $SubscriptionId = [string]$account.id }
    $SubscriptionId = ([guid]::Parse($SubscriptionId)).ToString()
    $group = Invoke-AzJson @('group', 'show', '--name', $ResourceGroupName, '--subscription', $SubscriptionId)
    $names = $null
    if ($group.ContainsKey('tags') -and $null -ne $group.tags -and
        $group.tags.ContainsKey('CodeSigningBaseName') -and $group.tags.CodeSigningBaseName) {
        $identityBytes = [Text.Encoding]::UTF8.GetBytes("$SubscriptionId|$($ResourceGroupName.ToLowerInvariant())")
        $suffix = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($identityBytes)).ToLowerInvariant().Substring(0, 12)
        $names = Get-AzureResourceNames -Suffix $suffix -BaseName $group.tags.CodeSigningBaseName
    }

    # Phase 2: discover exact names for new installations, retaining legacy name patterns.
    $resources = @(Invoke-AzJson @('resource', 'list', '--resource-group', $ResourceGroupName, '--subscription', $SubscriptionId,
        '--query', '[].{name:name,type:type}'))
    $appPattern = if ($names) { $names.App } else { 'app-cs-*' }
    $registryPattern = if ($names) { $names.Registry } else { 'crcs*' }
    $analysisPattern = if ($names) { $names.AnalysisJob } else { 'job-pssa-*' }
    $signerPattern = if ($names) { $names.SigningJob } else { 'job-signing-*' }
    $app = Get-Single @($resources | Where-Object { $_.type -eq 'Microsoft.Web/sites' -and $_.name -like $appPattern }) "web app $appPattern"
    $registry = Get-Single @($resources | Where-Object { $_.type -eq 'Microsoft.ContainerRegistry/registries' -and $_.name -like $registryPattern }) "Container Registry $registryPattern" -Optional
    $analysisJob = Get-Single @($resources | Where-Object { $_.type -eq 'Microsoft.App/jobs' -and $_.name -like $analysisPattern }) "analysis job $analysisPattern" -Optional
    $signerJob = Get-Single @($resources | Where-Object { $_.type -eq 'Microsoft.App/jobs' -and $_.name -like $signerPattern }) "signing job $signerPattern" -Optional
    # The plan is an ordered dictionary filled in the mandatory rollout order Signer -> Web -> Analysis,
    # independent of the order passed in -Components.
    $plan = [ordered]@{}
    foreach ($component in @('Signer', 'Web', 'Analysis')) {
        if ($component -notin $Components) { continue }
        if ($BuildImagesOnly) {
            if ($component -eq 'Web') { continue }
            if (-not $registry) { throw "Container Registry $registryPattern is missing; run install-codesigning.ps1 first." }
            $plan[$component] = 'image build only'
            continue
        }
        $job = switch ($component) { 'Signer' { $signerJob } 'Analysis' { $analysisJob } default { $null } }
        if ($component -ne 'Web' -and (-not $job -or -not $registry)) {
            # Explicitly requested components must exist; with the default selection they are skipped.
            if ($PSBoundParameters.ContainsKey('Components')) { throw "$component is not installed in $ResourceGroupName." }
            Write-Warning "$component is not installed and will be skipped."
            continue
        }
        $plan[$component] = if ($component -eq 'Web') { $app.name } else { $job.name }
    }
    if (-not $plan.Count) { throw 'No component to update.' }

    Write-Host "Target: subscription $SubscriptionId, resource group $ResourceGroupName"
    foreach ($entry in $plan.GetEnumerator()) {
        $current = if ($BuildImagesOnly) { '-' } elseif ($entry.Key -eq 'Web') { 'App Service package' } else { Get-JobImage $entry.Value }
        Write-Host ("  {0,-9} {1}  (current: {2})" -f $entry.Key, $entry.Value, $current)
    }

    # Phase 3: from the installation package, use the already verified artifacts;
    # from the repository, install dependencies, then test (npm test includes the build) or only build.
    if ($package) {
        Write-Host "Installation package $($package.version) (created $($package.createdAt)) verified."
    } else {
        Invoke-Npm @('ci') $root
        if ($SkipTests) { Write-Warning 'Tests are skipped as requested.' } else { Invoke-Npm @('test') $root }
        if ($SkipTests) { Invoke-Npm @('run', 'build') $root }
    }
    # Phase 4: read the application version from the built output; it becomes the image tag.
    $version = Get-ApplicationVersion $root
    Write-Host "Application version: $version"

    # Phase 5: confirmation. -WhatIf ends here; without -Approve the exact token UPDATE is required.
    if (-not $PSCmdlet.ShouldProcess("$ResourceGroupName ($($plan.Keys -join ', '))", "Roll out version $version")) { return }
    if (-not $Approve) {
        $answer = Read-Host "ACR builds and the live update cause costs and short interruptions. Type UPDATE to continue"
        if ($answer -cne 'UPDATE') { throw 'Update aborted; nothing was changed.' }
    }

    . (Join-Path $PSScriptRoot 'Scanner-Versions.ps1')
    # Phase 6: build images and the web package. Each build context is minimal and contains only
    # the files its Dockerfile needs, which keeps uploads small and images free of unrelated files.
    $temp = Join-Path ([IO.Path]::GetTempPath()) "Codesigning-update-$([guid]::NewGuid().ToString('N'))"
    $null = New-Item -ItemType Directory -Path $temp
    $images = @{}
    if ($plan.Contains('Signer')) {
        # Minimal build context; only the validation stage receives the signing test assets.
        $context = Join-Path $temp 'signer-context'
        Copy-Context $context @{ 'package.json' = 'package.json'; 'package-lock.json' = 'package-lock.json'; 'LICENSE' = 'LICENSE'; 'NOTICE' = 'NOTICE'; 'worker' = 'worker';
            'dist\src' = 'dist\src'; 'test\authenticode.test.ps1' = 'test\authenticode.test.ps1';
            'dist\test\verify-authenticode.js' = 'dist\test\verify-authenticode.js' }
        $images.Signer = Publish-Image $registry.name 'signer' $version $context 'worker\signing.Dockerfile'
    }
    if ($plan.Contains('Analysis')) {
        # Test output is removed from the context so that no test code ends up in the worker image.
        $context = Join-Path $temp 'worker-context'
        Copy-Context $context @{ 'package.json' = 'package.json'; 'package-lock.json' = 'package-lock.json'; 'LICENSE' = 'LICENSE'; 'NOTICE' = 'NOTICE'; 'dist' = 'dist';
            'worker' = 'worker'; '.dockerignore' = '.dockerignore' }
        Remove-Item -LiteralPath (Join-Path $context 'dist\test') -Recurse -Force
        $currentAnalysis = if ($analysisJob) {
            Invoke-AzJson @('containerapp', 'job', 'show', '--name', $analysisJob.name,
                '--resource-group', $ResourceGroupName, '--subscription', $SubscriptionId)
        } else { $null }
        if ($currentAnalysis) { Initialize-ScannerHistory -CurrentJob $currentAnalysis -Context $context -Registry $registry.name }
        $analysisVersionsPath = Join-Path $context 'worker\scanners\versions.json'
        $images.Analysis = Publish-Image $registry.name 'pssa-worker' $version $context 'worker\Dockerfile'
    }
    if ($plan.Contains('Web')) {
        if ($package) {
            $archive = Join-Path $root 'artifacts\web.zip'
        } else {
            # Source deployments still prepare their own runtime package.
            $stage = Join-Path $temp 'package'
            Copy-Context $stage @{ 'package.json' = 'package.json'; 'package-lock.json' = 'package-lock.json'; 'LICENSE' = 'LICENSE'; 'NOTICE' = 'NOTICE'; 'dist' = 'dist'; 'public' = 'public' }
            Remove-Item -LiteralPath (Join-Path $stage 'dist\test') -Recurse -Force
            Invoke-Npm @('ci', '--omit=dev', '--ignore-scripts') $stage
            $archive = Join-Path $temp 'app.zip'
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $archive)
        }
    }

    if ($BuildImagesOnly) {
        foreach ($entry in $images.GetEnumerator()) { Write-Host ("{0}: {1}" -f $entry.Key, $entry.Value) -ForegroundColor Green }
        Write-Host 'Only images were built; jobs and web app were not changed.'
        return
    }
    # Phase 7-9: rollout in the mandatory order Signer -> Web -> Analysis. All components parse shared
    # data with strict schemas, so no older component may ever see data that only a newer version writes. Each
    # step verifies itself and rolls back only its own component on failure; the next steps are then not started.
    if ($plan.Contains('Signer')) {
        Update-Job $plan.Signer $images.Signer
        Set-ScannerVersionProof -Job $plan.Signer -Image $images.Signer -Subscription $SubscriptionId -ResourceGroup $ResourceGroupName -InstallationOwner $group.tags.CodeSigningOwner
    }
    if ($plan.Contains('Web')) { Update-Web $plan.Web $archive }
    if ($plan.Contains('Analysis')) {
        Update-Job $plan.Analysis $images.Analysis -ReplicaTimeout 3600 -ExpectedImage $currentAnalysis.properties.template.containers[0].image
        Set-ScannerVersionProof -Job $plan.Analysis -Image $images.Analysis -Subscription $SubscriptionId -ResourceGroup $ResourceGroupName -VersionsPath $analysisVersionsPath -InstallationOwner $group.tags.CodeSigningOwner
    }
    Write-Host "Update to version $version completed: $($plan.Keys -join ', ')." -ForegroundColor Green
} finally {
    # Always remove build contexts, packages and backups, also after failures and rollbacks.
    if ($temp -and (Test-Path -LiteralPath $temp)) { Remove-Item -LiteralPath $temp -Recurse -Force }
}

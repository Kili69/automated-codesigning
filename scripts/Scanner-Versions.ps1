function Get-ScannerJobTagMap {
    param([Parameter(Mandatory)]$Job)
    $values = if ($Job -is [System.Collections.IDictionary]) { $Job['tags'] }
        elseif ($Job.PSObject.Properties['tags']) { $Job.tags }
        else { $null }
    $tags = @{}
    if ($values -is [System.Collections.IDictionary]) {
        foreach ($entry in $values.GetEnumerator()) { $tags[$entry.Key] = $entry.Value }
    } elseif ($values) {
        foreach ($property in $values.PSObject.Properties) { $tags[$property.Name] = $property.Value }
    }
    foreach ($key in @($tags.Keys)) {
        $value = $tags[$key]
        $tags[$key] = if ($value -is [DateTime]) { ($value | ConvertTo-Json -Compress).Trim('"') } else { [string]$value }
    }
    return $tags
}

function Set-ScannerVersionProof {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Image,
        [Parameter(Mandatory)][string]$Subscription, [Parameter(Mandatory)][string]$ResourceGroup,
        [string]$VersionsPath,
        [ValidatePattern('^codesigning-[a-f0-9]{12}$')][string]$InstallationOwner)
    if ($Image -notmatch '^[a-z0-9]{5,50}\.azurecr\.io/(pssa-worker|signer)@sha256:[a-f0-9]{64}$') {
        throw 'Scanner protocol requires an immutable installation image.'
    }
    $current = Invoke-AzJson @('containerapp', 'job', 'show', '--name', $Job, '--resource-group', $ResourceGroup, '--subscription', $Subscription)
    if ($current.properties.provisioningState -ne 'Succeeded' -or $current.properties.template.containers.Count -ne 1 -or
        $current.properties.template.containers[0].image -ne $Image) { throw 'Worker image must be verified before publishing scanner proof.' }
    $tags = Get-ScannerJobTagMap -Job $current
    if ($InstallationOwner) {
        if ($tags.ContainsKey('CodeSigningOwner') -and $tags.CodeSigningOwner -cne $InstallationOwner) {
            throw 'Worker ownership does not match the installation.'
        }
        $tags.CodeSigningOwner = $InstallationOwner
    }
    $tags.CodeSigningScannerProtocol = '1'
    $tags.CodeSigningScannerImage = $Image
    if ($VersionsPath) {
        $versions = Get-Content -LiteralPath $VersionsPath -Raw | ConvertFrom-Json -AsHashtable
        if ($versions.Count -ne 3) { throw 'Scanner versions must contain exactly three scanners.' }
        foreach ($name in @('PSScriptAnalyzer', 'Semgrep', 'Gitleaks')) {
            if ($versions[$name] -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$') { throw "Invalid scanner version: $name." }
        }
        $tags.CodeSigningScannerVersions = $versions | ConvertTo-Json -Compress
    }
    if (-not $PSCmdlet.ShouldProcess($Job, 'Publish verified scanner protocol')) { return }
    $file = [IO.Path]::GetTempFileName()
    try {
        @{ tags = $tags } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $file -Encoding utf8
        $null = Invoke-AzJson @('rest', '--method', 'patch', '--url', "https://management.azure.com$($current.id)?api-version=2025-01-01",
            '--body', "@$file", '--subscription', $Subscription)
        for ($attempt = 0; $attempt -lt 10; $attempt++) {
            $actual = Invoke-AzJson @('containerapp', 'job', 'show', '--name', $Job, '--resource-group', $ResourceGroup, '--subscription', $Subscription)
            if ($actual.properties.template.containers[0].image -ne $Image) { throw 'Worker image changed during scanner proof publication.' }
            $actualTags = Get-ScannerJobTagMap -Job $actual
            $confirmed = $true
            foreach ($key in $tags.Keys) {
                if (-not $actualTags.ContainsKey($key) -or $actualTags[$key] -cne $tags[$key]) { $confirmed = $false; break }
            }
            if ($confirmed) { return }
            if ($attempt -lt 9) { Start-Sleep -Seconds 5 }
        }
        throw 'Scanner metadata not confirmed after publication.'
    } finally { Remove-Item -LiteralPath $file -Force }
}

# Modify only the generated build context. A verified installed image supplies old
# scanner versions so an application update cannot downgrade tools needed by queued manifests.
function Initialize-ScannerHistory {
    param([Parameter(Mandatory)]$CurrentJob, [Parameter(Mandatory)][string]$Context,
        [Parameter(Mandatory)][string]$Registry)
    $tags = Get-ScannerJobTagMap -Job $CurrentJob
    if (-not $tags.ContainsKey('CodeSigningScannerProtocol')) { return }
    $image = [string]$CurrentJob.properties.template.containers[0].image
    if ($tags.CodeSigningScannerProtocol -ne '1' -or $tags.CodeSigningScannerImage -cne $image -or
        $image -notmatch "^$([regex]::Escape($Registry))\.azurecr\.io/pssa-worker@sha256:[a-f0-9]{64}$" -or
        -not $tags.ContainsKey('CodeSigningScannerVersions')) {
        throw 'Existing scanner protocol/image is not confirmed. Resolve any pending scanner rollout before updating the application.'
    }
    $versions = $tags.CodeSigningScannerVersions | ConvertFrom-Json -AsHashtable
    if ($versions.Count -ne 3) { throw 'Existing scanner version history is invalid.' }
    foreach ($name in @('PSScriptAnalyzer', 'Semgrep', 'Gitleaks')) {
        if ($versions[$name] -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$') { throw "Invalid existing scanner version: $name." }
    }
    $versions | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Context 'worker\scanners\versions.json') -Encoding utf8NoBOM
    $dockerfile = Join-Path $Context 'worker\Dockerfile'
    $content = Get-Content -LiteralPath $dockerfile -Raw
    if ([regex]::Matches($content, '(?m)^USER 10001:10001\r?$').Count -ne 1) { throw 'Unexpected analysis Dockerfile layout.' }
    $copy = "COPY --from=scanner-history /opt/scanners /opt/scanners`n" +
        "COPY --from=scanner-history /usr/local/share/powershell/Modules/PSScriptAnalyzer /usr/local/share/powershell/Modules/PSScriptAnalyzer`n"
    ("FROM $image AS scanner-history`n" + $content.Replace('USER 10001:10001', $copy + 'USER 10001:10001')) |
        Set-Content -LiteralPath $dockerfile -Encoding utf8NoBOM
}

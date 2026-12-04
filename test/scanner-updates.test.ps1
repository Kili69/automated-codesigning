$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'scripts\Scanner-Versions.ps1')
$directory = Join-Path ([IO.Path]::GetTempPath()) "scanner-regression-$([guid]::NewGuid().ToString('N'))"
$image = "crtest.azurecr.io/pssa-worker@sha256:$('a' * 64)"
function Invoke-AzJson {
    param([Parameter(ValueFromRemainingArguments)][string[]]$Arguments)
    if ($Arguments[0] -eq 'rest') {
        $script:patches++
        $path = $Arguments[[array]::IndexOf($Arguments, '--body') + 1].TrimStart('@')
        $body = Get-Content -LiteralPath $path -Raw
        $document = [System.Text.Json.JsonDocument]::Parse($body)
        try {
            if ($document.RootElement.GetProperty('tags').GetProperty('CodeSigningEmailVerifiedAt').GetString() -cne '2026-12-02T19:33:28.147Z') {
                throw 'ISO Exchange proof timestamp must not be converted to a culture-dependent string.'
            }
        } finally { $document.Dispose() }
        $script:job.tags = ($body | ConvertFrom-Json -AsHashtable:$script:useDictionary).tags
    }
    return $script:job
}
try {
    $null = New-Item -ItemType Directory -Path (Join-Path $directory 'worker\scanners') -Force
    $versionPath = Join-Path $directory 'worker\scanners\versions.json'
    foreach ($script:useDictionary in @($false, $true)) {
    $script:patches = 0
    $script:job = @{
        id = '/subscriptions/test/resourceGroups/test/providers/Microsoft.App/jobs/test'
        tags = @{ CodeSigningEmailSender = 'keep@example.test'; CodeSigningEmailVerifiedAt = '2026-12-02T19:33:28.147Z' }
        properties = @{
            provisioningState = 'Succeeded'
            template = @{ containers = @(@{ image = $image; name = 'keep' }) }
        }
    } | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable:$script:useDictionary
    '{"PSScriptAnalyzer":"1.26.0","Semgrep":"1.200.0","Gitleaks":"8.31.0"}' | Set-Content -LiteralPath $versionPath -Encoding utf8NoBOM
    Set-ScannerVersionProof -Job 'test' -Image $image -Subscription 'test' -ResourceGroup 'test' -VersionsPath $versionPath -InstallationOwner 'codesigning-123456abcdef' -WhatIf
    if ($script:patches) { throw 'WhatIf must not publish metadata.' }
    Set-ScannerVersionProof -Job 'test' -Image $image -Subscription 'test' -ResourceGroup 'test' -VersionsPath $versionPath -InstallationOwner 'codesigning-123456abcdef'
    if ($script:patches -ne 1 -or $script:job.tags.CodeSigningEmailSender -ne 'keep@example.test') { throw 'Proof publication lost unrelated tags.' }
    if ($script:job.tags.CodeSigningOwner -ne 'codesigning-123456abcdef') { throw 'Legacy worker ownership was not restored.' }
    if ($script:job.properties.template.containers[0].name -ne 'keep') { throw 'Proof publication changed the template.' }
    Copy-Item -LiteralPath (Join-Path $root 'worker\Dockerfile') -Destination (Join-Path $directory 'worker\Dockerfile')
    Initialize-ScannerHistory -CurrentJob $script:job -Context $directory -Registry 'crtest'
    $docker = Get-Content -LiteralPath (Join-Path $directory 'worker\Dockerfile') -Raw
    if (-not $docker.StartsWith("FROM $image AS scanner-history") -or
        $docker -notmatch 'COPY --from=scanner-history /opt/scanners /opt/scanners' -or
        $docker -notmatch 'COPY --from=scanner-history /usr/local/share/powershell/Modules/PSScriptAnalyzer') {
        throw 'Application updates must preserve all old scanner installations.'
    }
    if ((Get-Content -LiteralPath $versionPath -Raw | ConvertFrom-Json).Semgrep -ne '1.200.0') { throw 'Application update reset the active scanner version.' }
    $script:job.tags.CodeSigningScannerImage = $image.Replace('aaaa', 'bbbb')
    $rejected = $false
    try { Initialize-ScannerHistory -CurrentJob $script:job -Context $directory -Registry 'crtest' }
    catch {
        if ($_.Exception.Message -notmatch 'not confirmed') { throw }
        $rejected = $true
    }
    if (-not $rejected) { throw 'Unconfirmed rollout must not be overwritten.' }
    $script:job.tags.CodeSigningOwner = 'codesigning-aaaaaaaaaaaa'
    $rejected = $false
    try { Set-ScannerVersionProof -Job 'test' -Image $image -Subscription 'test' -ResourceGroup 'test' -InstallationOwner 'codesigning-123456abcdef' }
    catch {
        if ($_.Exception.Message -notmatch 'ownership') { throw }
        $rejected = $true
    }
    if (-not $rejected -or $script:patches -ne 1) { throw 'Conflicting worker ownership must not be overwritten.' }
    }
    & {
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts\Update-Azure.ps1'), [ref]$null, [ref]$null)
        $publisher = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Publish-Image' }, $false)
        Set-Item Function:\Publish-Image -Value $publisher.Body.GetScriptBlock()
        $calls = [Collections.Generic.List[object]]::new()
        function Invoke-AzJson {
            param([string[]]$Arguments)
            $calls.Add($Arguments)
            if ($Arguments[0] -eq 'acr' -and $Arguments[1] -eq 'repository') { return "sha256:$('a' * 64)" }
        }
        $SubscriptionId = 'test'
        $built = Publish-Image -Registry 'crtest' -Repository 'pssa-worker' -Version '1.0.2026120304' -Context $directory -Dockerfile 'worker\Dockerfile'
        $selected = $calls[0][[array]::IndexOf($calls[0], '--file') + 1]
        if ($selected -cne (Join-Path $directory 'worker\Dockerfile') -or
            -not (Get-Content -LiteralPath $selected -Raw).StartsWith("FROM $image AS scanner-history")) {
            throw 'ACR must use the generated context Dockerfile, not the repository Dockerfile resolved from the current directory.'
        }
        if ($built -cne $image) { throw 'Context selection must preserve immutable image publication.' }
    }
    Write-Output 'Scanner proof, WhatIf, legacy ownership, unrelated tags, history, context Dockerfile and stale-image guards passed.'
} finally {
    if (Test-Path -LiteralPath $directory) { Remove-Item -LiteralPath $directory -Recurse -Force }
}

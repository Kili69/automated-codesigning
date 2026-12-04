#Requires -Version 7.4

function Get-AzureResourceNames {
    param(
        [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{12}$')][string]$Suffix,
        [string]$BaseName = ''
    )
    $base = $BaseName.Trim().ToLowerInvariant()
    if ($BaseName -and ($base.Length -lt 2 -or $base.Length -gt 30 -or
        $base -cnotmatch '^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$')) {
        throw 'Base name must contain 2-30 ASCII letters, digits or single hyphens, start with a letter and end with a letter or digit.'
    }
    $standard = if ($base) { $base } else { 'cs' }
    $component = if ($base) { "$base-" } else { '' }
    $compact = $standard.Replace('-', '')
    $storageBase = $compact.Substring(0, [Math]::Min(10, $compact.Length))
    $vaultBase = $compact.Substring(0, [Math]::Min(8, $compact.Length))
    return @{
        BaseName = $base
        App = "app-$standard-$Suffix"
        AppPlan = "asp-$standard-$Suffix"
        Storage = "st$storageBase$Suffix"
        Vault = "kv-$vaultBase-$Suffix"
        Foundry = "ai-$standard-$Suffix"
        Vnet = "vnet-$standard-$Suffix"
        Registry = "cr$compact$Suffix"
        Environment = "cae-$standard-$Suffix"
        ManagedResourceGroup = "ME-$standard-$Suffix"
        LoginIdentity = "id-login-$component$Suffix"
        AnalysisIdentity = "id-analysis-$component$Suffix"
        SigningIdentity = "id-signing-$component$Suffix"
        AnalysisJob = "job-pssa-$component$Suffix"
        SigningJob = "job-signing-$component$Suffix"
        BlobEndpoint = "pep-blob-$component$Suffix"
        QueueEndpoint = "pep-queue-$component$Suffix"
        VaultEndpoint = "pep-vault-$component$Suffix"
    }
}

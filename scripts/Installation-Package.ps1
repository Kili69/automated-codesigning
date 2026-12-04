<#
.SYNOPSIS
Helper functions that let install-codesigning.ps1 and Update-Azure.ps1 run from the installation package.

.DESCRIPTION
scripts/build-package.mjs creates the folder installationpackage/ with the already built application
and writes package-manifest.json (version, source commit and SHA-256 of every file). When
install-codesigning.ps1 or Update-Azure.ps1 is started from installationpackage\scripts, the folder above
the scripts contains that manifest ("package mode"). In package mode the scripts:

    1. verify that every file listed in the manifest is present and unchanged,
    2. check that the compiled application version matches the manifest,
    3. deploy artifacts/web.zip unchanged, including its production dependencies.

Package mode never uses Node.js, npm or an adjacent source repository.

Started from the repository's scripts folder (no manifest), the scripts behave as before and build
and test the working tree themselves.

The file only defines functions; install-codesigning.ps1 and Update-Azure.ps1 load it via dot-sourcing.

.EXAMPLE
PS> . (Join-Path $PSScriptRoot 'Installation-Package.ps1')
PS> if (Test-InstallationPackage $root) { $package = Assert-InstallationPackage $root }

.NOTES
AUTHOR        Andreas Lucas
OWNER         Andreas Lucas
CREATED       2026-11-11
LASTMODIFIED  2026-11-11
REQUIREMENTS  PowerShell 7.4 or later.

These fields are kept under .NOTES because PowerShell comment-based help does not know keywords such
as .AUTHOR; an unknown keyword would make Get-Help ignore the whole help block.
#>
Set-StrictMode -Version Latest

<#
.SYNOPSIS
Returns $true if $Root is an installation package (contains package-manifest.json).
#>
function Test-InstallationPackage {
    param([Parameter(Mandatory)][string]$Root)
    return Test-Path -LiteralPath (Join-Path $Root 'package-manifest.json') -PathType Leaf
}

<#
.SYNOPSIS
Verifies the installation package against its manifest and returns the manifest.
.DESCRIPTION
Every file listed in package-manifest.json must exist with exactly the recorded SHA-256 hash. A changed
or missing file stops the installation or update, because the package would no longer be the tested one.
.OUTPUTS
The manifest (format, version, sourceCommit, createdAt, files) as a hashtable.
#>
function Assert-InstallationPackage {
    param([Parameter(Mandatory)][string]$Root)
    $manifest = Get-Content -LiteralPath (Join-Path $Root 'package-manifest.json') -Raw | ConvertFrom-Json -AsHashtable
    if ($manifest.format -ne 'codesigning-installation-package-v2' -or $manifest.version -cnotmatch '^\d+\.\d+\.\d{10,}(-[A-Za-z0-9][A-Za-z0-9.-]*)?$' -or
        $manifest.version.Length -gt 128 -or
        $manifest.files -isnot [hashtable] -or -not $manifest.files.ContainsKey('artifacts/web.zip') -or
        -not $manifest.files.ContainsKey('dist/src/version.js')) {
        throw 'Invalid package-manifest.json. Create the installation package again with npm run package.'
    }
    foreach ($entry in $manifest.files.GetEnumerator()) {
        # Manifest paths are relative with forward slashes; reject anything that could leave the package.
        if ($entry.Key -match '(^|/)\.\.(/|$)|^/|:') { throw "Invalid path in package-manifest.json: $($entry.Key)" }
        $path = Join-Path $Root ($entry.Key -replace '/', [IO.Path]::DirectorySeparatorChar)
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Installation package incomplete: $($entry.Key) is missing." }
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $entry.Value) {
            throw "Installation package changed after packaging: $($entry.Key). Create it again with npm run package."
        }
    }
    if ((Get-ApplicationVersion $Root) -cne $manifest.version) {
        throw 'Installation package version does not match the compiled application. Create the installation package again with npm run package.'
    }
    return $manifest
}

<#
.SYNOPSIS
Reads the compiled application version without executing JavaScript.
#>
function Get-ApplicationVersion {
    param([Parameter(Mandatory)][string]$Root)
    $compiled = Get-Content -LiteralPath (Join-Path $Root 'dist\src\version.js') -Raw
    $version = [regex]::Match($compiled, 'applicationVersion = "(\d+\.\d+\.\d{10,}(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?)"')
    if (-not $version.Success) {
        throw 'Application version could not be verified in dist/src/version.js.'
    }
    return $version.Groups[1].Value
}

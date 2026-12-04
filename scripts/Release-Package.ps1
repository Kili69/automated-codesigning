#Requires -Version 7.4

<#
.SYNOPSIS
Creates a complete installation ZIP from a verified main-branch package.
.DESCRIPTION
Verifies every manifest hash and the compiled version before archiving. Requires an
unsuffixed application version and the expected source commit so a development or stale
package cannot be published as a stable release. Includes hidden files such as .dockerignore.
Does not build, contact Azure/GitHub, publish a release or overwrite an existing archive.
.PARAMETER PackageRoot
Directory containing the built installation package and package-manifest.json.
.PARAMETER SourceCommit
Expected full Git commit SHA of the tested main source.
.PARAMETER OutputDirectory
Destination outside PackageRoot. Created if absent; existing files are preserved.
.OUTPUTS
System.Management.Automation.PSCustomObject with Version and the absolute Archive path.
.EXAMPLE
.\scripts\Release-Package.ps1 -PackageRoot .\installationpackage -SourceCommit (git rev-parse HEAD) -OutputDirectory .\release-artifacts
Archive the already built, tested main package without rebuilding or publishing it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$SourceCommit,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Installation-Package.ps1')

$packagePath = (Resolve-Path -LiteralPath $PackageRoot).ProviderPath
$manifest = Assert-InstallationPackage $packagePath
if ($manifest.version -cnotmatch '^\d+\.\d+\.\d{10,}$') {
    throw 'Stable releases require an unsuffixed main-branch application version.'
}
if ($manifest.sourceCommit -cne $SourceCommit) {
    throw 'Installation package source commit differs from the tested release commit.'
}
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$relative = [IO.Path]::GetRelativePath($packagePath, $outputPath)
if (![IO.Path]::IsPathRooted($relative) -and $relative -ne '..' -and
    !$relative.StartsWith("..$([IO.Path]::DirectorySeparatorChar)", [StringComparison]::Ordinal)) {
    throw 'Release output must be outside the installation package.'
}
$archive = Join-Path $outputPath "automated-codesigning-$($manifest.version)-installation.zip"
if (Test-Path -LiteralPath $archive) { throw 'Release archive already exists; it will not be overwritten.' }
$null = [IO.Directory]::CreateDirectory($outputPath)
[IO.Compression.ZipFile]::CreateFromDirectory($packagePath, $archive, [IO.Compression.CompressionLevel]::Optimal, $false)
[pscustomobject]@{ Version = $manifest.version; Archive = $archive }

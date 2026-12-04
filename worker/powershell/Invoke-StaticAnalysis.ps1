#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputPath,
    [ValidatePattern('^\d+\.\d+\.\d+(?:\.\d+)?$')][string]$AnalyzerVersion
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$requirements = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'requirements.psd1')
if (-not $AnalyzerVersion) { $AnalyzerVersion = $requirements.PSScriptAnalyzer }
Import-Module PSScriptAnalyzer -RequiredVersion $AnalyzerVersion -ErrorAction Stop
$records = [System.Collections.Generic.List[object]]::new()
foreach ($suppressed in @($false, $true)) {
    $parameters = @{ Path = $InputPath; Settings = @{ IncludeDefaultRules = $true } }
    if ($suppressed) { $parameters.SuppressedOnly = $true }
    foreach ($finding in @(Invoke-ScriptAnalyzer @parameters -ErrorAction Stop)) {
        if ($records.Count -ge 1000) { throw 'Befundlimit erreicht; Analyse ist unvollstaendig.' }
        $records.Add(@{
            ruleName = [string]$finding.RuleName
            severity = [string]$finding.Severity
            message = [string]$finding.Message
            suppressed = $suppressed
            line = if ($finding.Extent) { [int]$finding.Extent.StartLineNumber } else { 0 }
            column = if ($finding.Extent) { [int]$finding.Extent.StartColumnNumber } else { 0 }
        })
    }
}
@{
    engineVersion = $AnalyzerVersion
    powerShellVersion = $PSVersionTable.PSVersion.ToString()
    findings = @($records.ToArray())
} | ConvertTo-Json -Depth 8 -Compress

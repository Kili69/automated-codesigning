#Requires -Version 7.4
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
$runner = Join-Path $root 'worker\powershell\Invoke-StaticAnalysis.ps1'
$directory = Join-Path ([System.IO.Path]::GetTempPath()) "pssa-test-$([guid]::NewGuid())"
$null = New-Item -ItemType Directory -Path $directory
try {
    $marker = Join-Path $directory 'must-not-execute.txt'
    $input = Join-Path $directory 'sample.ps1'
    "Set-Content -LiteralPath '$($marker.Replace("'", "''"))' -Value executed`nWrite-Host 'test'" |
        Set-Content -LiteralPath $input -Encoding utf8NoBOM
    $result = (& $runner -InputPath $input) | ConvertFrom-Json
    if ($result.engineVersion -ne '1.25.0') { throw 'Wrong analyzer version.' }
    if (@($result.findings | Where-Object ruleName -eq 'PSAvoidUsingWriteHost').Count -ne 1) { throw 'Expected real Write-Host finding.' }
    if (Test-Path -LiteralPath $marker) { throw 'Uploaded script was executed.' }
    $nodeTest = @'
import assert from "node:assert/strict";
import {readFile, access} from "node:fs/promises";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
const {PowerShellAnalyzer} = await import(pathToFileURL(join(process.argv[1], "dist", "src", "analysis", "powershell.js")));
const source = await readFile(process.argv[2]);
const result = await new PowerShellAnalyzer().analyze(source, new AbortController().signal);
assert.equal(result.engineVersion, "1.25.0");
assert.ok(result.findings.some(item => item.ruleName === "PSAvoidUsingWriteHost"));
assert.deepEqual(await readFile(process.argv[2]), source);
await assert.rejects(access(process.argv[3]), {code: "ENOENT"});
assert.deepEqual((await new PowerShellAnalyzer().analyze(Buffer.from("param()\n"), new AbortController().signal)).findings, []);
'@
    & node --input-type=module -e $nodeTest $root $input $marker
    if ($LASTEXITCODE -ne 0) { throw 'Node-to-PowerShell analyzer integration failed.' }
    @'
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification='Test')]
param()
Write-Host 'test'
'@ | Set-Content -LiteralPath $input -Encoding utf8NoBOM
    $suppressed = (& $runner -InputPath $input) | ConvertFrom-Json
    if (@($suppressed.findings | Where-Object { $_.ruleName -eq 'PSAvoidUsingWriteHost' -and $_.suppressed }).Count -ne 1) {
        throw 'Suppressed findings must also be retained.'
    }
    Write-Host 'PASS: real pinned PSScriptAnalyzer, Node process integration and suppressed findings; source never executed.'
} finally {
    Remove-Item -LiteralPath $directory -Recurse -Force
}

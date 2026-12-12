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
const scanner = new PowerShellAnalyzer();
const moduleSource = Buffer.from(`Set-Content -LiteralPath '${process.argv[3].replaceAll("'", "''")}' -Value executed\nWrite-Host 'test'\n`);
const module = await scanner.analyze(moduleSource, new AbortController().signal, undefined, "example.PSM1");
assert.ok(module.findings.some(item => item.ruleName === "PSAvoidUsingWriteHost"));
const manifestSource = Buffer.from("@{ ModuleVersion = '1.0.0'; FunctionsToExport = '*' }\n");
const manifest = await scanner.analyze(manifestSource, new AbortController().signal, undefined, "example.psd1");
assert.ok(manifest.findings.some(item => item.ruleName === "PSUseToExportFieldsInManifest"), JSON.stringify(manifest));
for (const extension of ["psm1", "psd1"]) {
  const filename = `CodeSigningExample.${extension}`;
  const path = join(process.argv[1], "examples", "CodeSigningExample", filename);
  const source = await readFile(path);
  const result = await scanner.analyze(source, new AbortController().signal, undefined, filename);
  assert.equal(result.engineVersion, "1.25.0");
  assert.deepEqual(result.findings, [], JSON.stringify(result));
  assert.deepEqual(await readFile(path), source);
}
await scanner.analyze(Buffer.from(`@{ Value = $(Set-Content -LiteralPath '${process.argv[3].replaceAll("'", "''")}' -Value executed) }\n`),
  new AbortController().signal, undefined, "untrusted.psd1");
for (const filename of ["invalid.psm1", "invalid.psd1"]) {
  const invalid = await scanner.analyze(Buffer.from("@{\n"), new AbortController().signal, undefined, filename);
  assert.ok(invalid.findings.some(item => item.severity === "ParseError"), JSON.stringify(invalid));
}
await assert.rejects(scanner.analyze(Buffer.from("print('hello')"), new AbortController().signal, undefined, "source.py"),
  /nicht unterstuetztes Dateiformat/);
await assert.rejects(access(process.argv[3]), {code: "ENOENT"});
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
    Write-Host 'PASS: real pinned PSScriptAnalyzer, example module/manifest, Node process integration and suppressed findings; source never executed.'
} finally {
    Remove-Item -LiteralPath $directory -Recurse -Force
}

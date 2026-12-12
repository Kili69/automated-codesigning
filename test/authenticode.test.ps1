$ErrorActionPreference = 'Stop'
Import-Module OpenAuthenticode -RequiredVersion '0.6.3'
$directory = Join-Path ([IO.Path]::GetTempPath()) ('codesigning-test-' + [Guid]::NewGuid())
[IO.Directory]::CreateDirectory($directory) | Out-Null
$rsa = [System.Security.Cryptography.RSA]::Create(2048)
try {
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=Ephemeral signing test', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $oids = [System.Security.Cryptography.OidCollection]::new()
    $oids.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3')) | Out-Null
    $request.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
    $request.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
    $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1), [DateTimeOffset]::UtcNow.AddDays(1))
    $cases = @(
        @{ extension = '.ps1'; source = "# Grüße`nWrite-Output 'test'" }
        @{ extension = '.psm1'; source = "# Grüße`nfunction Get-Example { 'hello' }`nExport-ModuleMember -Function Get-Example" }
        @{ extension = '.psd1'; source = "# Grüße`n@{ RootModule = 'Example.psm1'; ModuleVersion = '1.0.0' }" }
    )
    $count = 0
    foreach ($case in $cases) {
      foreach ($newline in @('', "`n", "`r`n")) {
        $lineEnding = if ($newline -eq "`r`n") { "`r`n" } else { "`n" }
        $source = $case.source.Replace("`n", $lineEnding) + $newline
        foreach ($bom in @($false, $true)) {
            $path = Join-Path $directory "script$($case.extension)"
            $encoding = [Text.UTF8Encoding]::new($bom)
            [IO.File]::WriteAllText($path, $source, $encoding)
            $original = [IO.File]::ReadAllBytes($path)
            $originalPath = Join-Path $directory "original$($case.extension)"
            [IO.File]::WriteAllBytes($originalPath, $original)
            Set-OpenAuthenticodeSignature -LiteralPath $path -Certificate $certificate -HashAlgorithm SHA256 -IncludeOption EndCertOnly
            $signed = [IO.File]::ReadAllBytes($path)
            if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$signed[0..($original.Length - 1)], $original)) {
                throw 'Original bytes were changed.'
            }
            $suffix = [Text.Encoding]::UTF8.GetString($signed, $original.Length, $signed.Length - $original.Length)
            if ($suffix -cnotmatch '^\r?\n# SIG # Begin signature block\r?\n(?:# [A-Za-z0-9+/=]+\r?\n)+# SIG # End signature block(?:\r?\n)?$') {
                throw 'Unexpected signature block shape.'
            }
            $fingerprint = $certificate.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
            $job = Join-Path $directory 'job.json'
            @{ file = $path; mode = 'verify'; hashAlgorithm = 'SHA256'; certificate = @{
                name = 'Synthetic'; certificateId = 'https://kv-test.vault.azure.net/certificates/cs-test/1'
                keyId = 'https://kv-test.vault.azure.net/keys/cs-test/1'
                expiresAt = $certificate.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                der = [Convert]::ToBase64String($certificate.RawData); thumbprint = $fingerprint
            } } |
                ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $job -Encoding utf8
            & (Join-Path $PSScriptRoot '..\worker\signing\sign.ps1') -Job $job
            & node (Join-Path $PSScriptRoot '..\dist\test\verify-authenticode.js') $originalPath $path $job
            if ($LASTEXITCODE -ne 0) { throw 'Node signing adapter rejected a valid signature.' }
            $signed[0] = $signed[0] -bxor 1
            [IO.File]::WriteAllBytes($path, $signed)
            $rejected = $false
            try { & (Join-Path $PSScriptRoot '..\worker\signing\sign.ps1') -Job $job }
            catch { $rejected = $true }
            if (-not $rejected) { throw 'Tampered script was accepted.' }
            & node (Join-Path $PSScriptRoot '..\dist\test\verify-authenticode.js') $originalPath $path $job reject
            if ($LASTEXITCODE -ne 0) { throw 'Node signing adapter accepted a tampered signature.' }
            $count++
        }
      }
    }
    Write-Output "Authenticode: $count UTF-8/BOM/newline round trips and $count tamper rejections passed; no submitted code executed."
    $example = Join-Path $PSScriptRoot '..\examples\CodeSigningExample'
    $moduleDirectory = Join-Path $directory 'CodeSigningExample'
    [IO.Directory]::CreateDirectory($moduleDirectory) | Out-Null
    foreach ($extension in @('psm1', 'psd1')) {
        $originalPath = Join-Path $example "CodeSigningExample.$extension"
        $path = Join-Path $moduleDirectory "CodeSigningExample.$extension"
        Copy-Item -LiteralPath $originalPath -Destination $path
        Set-OpenAuthenticodeSignature -LiteralPath $path -Certificate $certificate -HashAlgorithm SHA256 -IncludeOption EndCertOnly
        $signed = [IO.File]::ReadAllBytes($path)
        $job = Join-Path $directory 'example-job.json'
        @{ file = $path; mode = 'verify'; hashAlgorithm = 'SHA256'; certificate = @{
            name = 'Synthetic'; certificateId = 'https://kv-test.vault.azure.net/certificates/cs-test/1'
            keyId = 'https://kv-test.vault.azure.net/keys/cs-test/1'
            expiresAt = $certificate.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            der = [Convert]::ToBase64String($certificate.RawData); thumbprint = $fingerprint
        } } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $job -Encoding utf8
        & (Join-Path $PSScriptRoot '..\worker\signing\sign.ps1') -Job $job
        & node (Join-Path $PSScriptRoot '..\dist\test\verify-authenticode.js') $originalPath $path $job
        if ($LASTEXITCODE -ne 0) { throw "Application rejected signed example .$extension." }
        $signed[0] = $signed[0] -bxor 1
        [IO.File]::WriteAllBytes($path, $signed)
        $rejected = $false
        try { & (Join-Path $PSScriptRoot '..\worker\signing\sign.ps1') -Job $job }
        catch { $rejected = $true }
        if (-not $rejected) { throw "Tampered example .$extension was accepted." }
        & node (Join-Path $PSScriptRoot '..\dist\test\verify-authenticode.js') $originalPath $path $job reject
        if ($LASTEXITCODE -ne 0) { throw "Application accepted tampered example .$extension." }
        $signed[0] = $signed[0] -bxor 1
        [IO.File]::WriteAllBytes($path, $signed)
    }
    $manifestPath = Join-Path $moduleDirectory 'CodeSigningExample.psd1'
    $manifest = Test-ModuleManifest -Path $manifestPath
    if ($manifest.Version -ne [version]'1.0.0' -or
        @($manifest.ExportedFunctions.Keys).Count -ne 1 -or
        -not $manifest.ExportedFunctions.ContainsKey('Get-CodeSigningGreeting')) {
        throw 'Example manifest exports do not match the expected module.'
    }
    $module = Import-Module -Name $manifestPath -Force -PassThru
    try {
        if ((CodeSigningExample\Get-CodeSigningGreeting) -cne 'Hello, PowerShell!' -or
            (CodeSigningExample\Get-CodeSigningGreeting -Name 'Ada') -cne 'Hello, Ada!') {
            throw 'Signed example module returned an unexpected greeting.'
        }
        $rejected = $false
        try { CodeSigningExample\Get-CodeSigningGreeting -Name '' | Out-Null }
        catch [System.Management.Automation.ParameterBindingException] { $rejected = $true }
        if (-not $rejected) { throw 'Example module accepted an empty name.' }
    } finally {
        Remove-Module -ModuleInfo $module -Force
    }
    Write-Output 'PASS: example module/manifest signed and verified by the application; both tamper checks rejected; signed module imported and executed successfully. Ephemeral certificate, no TSA or trust-store changes.'
} finally {
    $rsa.Dispose()
    if ($certificate) { $certificate.Dispose() }
    [IO.Directory]::Delete($directory, $true)
}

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
    $cases = @("Write-Output 'test'", "Write-Output 'test'`n", "# Gruesse`r`nWrite-Output 'Grüße'`r`n")
    $count = 0
    foreach ($source in $cases) {
        foreach ($bom in @($false, $true)) {
            $path = Join-Path $directory 'script.ps1'
            $encoding = [Text.UTF8Encoding]::new($bom)
            [IO.File]::WriteAllText($path, $source, $encoding)
            $original = [IO.File]::ReadAllBytes($path)
            $originalPath = Join-Path $directory 'original.ps1'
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
    Write-Output "Authenticode: $count UTF-8/BOM/newline round trips and $count tamper rejections passed; no submitted code executed."
} finally {
    $rsa.Dispose()
    if ($certificate) { $certificate.Dispose() }
    [IO.Directory]::Delete($directory, $true)
}

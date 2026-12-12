<#
.SYNOPSIS
Signs a PowerShell script, module or data file with Authenticode using a non-exportable Azure Key Vault key, or verifies
an existing signature.

.DESCRIPTION
Helper script of the signing service (Container Apps job job-signing-*). It is never called by users.
src/signing/authenticode.ts writes the file to sign and a JSON job description into a private
temporary folder, starts this script with pwsh and afterwards checks that only a signature block was
appended to the unchanged original bytes.

The private key never leaves Key Vault: OpenAuthenticode sends only the hash to the Key Vault
keys/sign operation, authenticated with the job's managed identity (-TokenSource Default).

Processing steps:
1. Load the job description and accept only the hash algorithms provided by the central algorithm
   registry (src/signing/algorithms.ts; currently SHA256).
2. Check that the certificate in the job matches its SHA-256 fingerprint (the certificate selected
   by the signing service, possibly the one bound to the requestor group at check-in).
3. Mode "sign":
   - certificate must be valid right now,
   - load the Key Vault key and confirm that Key Vault still holds exactly this certificate
     (protects against a certificate rotated between selection and signing),
   - optionally add an RFC 3161 time stamp; if that fails for any reason, the original bytes are
     restored and the file is signed without a time stamp. The outcome is written to the
     timestampResult file so the caller can show a warning.
4. Both modes: read the signature back and require exactly one signature by the expected certificate
   with the expected hash algorithm. Mode "verify" is used to re-check an already signed file.

Any error ends the script with a terminating error (non-zero exit code); the caller then treats
signing as failed and nothing is released.

Job description (JSON, path passed with -Job):
    file             Path of the .ps1, .psm1 or .psd1 file; signed in place.
    mode             "sign" or "verify".
    hashAlgorithm    Authenticode hash algorithm, e.g. "SHA256".
    certificate      Selected certificate: der (Base64), thumbprint (SHA-256, upper-case hex),
                     certificateId (versioned Key Vault certificate URL), keyId, name, expiresAt.
    timestampServer  Optional RFC 3161 time-stamp URL (only for mode "sign").
    timestampResult  Path of the result file; required when timestampServer is set.

Time-stamp result file (JSON):
    { "status": "GRANTED", "time": "<ISO 8601 UTC>" }   or   { "status": "FAILED", "error": "<reason>" }

.PARAMETER Job
Path of the JSON job description written by src/signing/authenticode.ts.

.EXAMPLE
PS> pwsh -NoLogo -NoProfile -NonInteractive -File worker/signing/sign.ps1 -Job /tmp/codesigning-x/job.json

How the signing service calls the script inside the signer container.

.NOTES
AUTHOR        Andreas Lucas
OWNER         Andreas Lucas
CREATED       2026-11-06
LASTMODIFIED  2026-11-11
REQUIREMENTS  PowerShell 7.4 or later; module OpenAuthenticode 0.6.3 (installed in the signer image by
              worker/signing.Dockerfile); for mode "sign" a managed identity with Key Vault keys/sign and
              certificate read permission; outbound access to the time-stamp server if one is configured.

The signature is checked with -SkipCertificateCheck: this script verifies cryptographic integrity and
the exact signer certificate. Trust in the issuing CA is enforced by the systems that run the script.

These fields are kept under .NOTES because PowerShell comment-based help does not know keywords such
as .AUTHOR; an unknown keyword would make Get-Help ignore the whole help block.
#>
param([Parameter(Mandatory)][string]$Job)
$ErrorActionPreference = 'Stop'
# Pinned module version; the signer image installs exactly this version.
Import-Module OpenAuthenticode -RequiredVersion '0.6.3'
$config = Get-Content -LiteralPath $Job -Raw | ConvertFrom-Json
# Hash algorithm comes from the central algorithm registry (src/signing/algorithms.ts); only known values are accepted.
# -cnotin compares case-sensitively, so only the exact spelling 'SHA256' passes.
$hashAlgorithm = [string]$config.hashAlgorithm
if ($hashAlgorithm -cnotin @('SHA256')) { throw 'Unsupported Authenticode hash algorithm.' }
# The job carries the certificate and its fingerprint; both must belong together.
$expected = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
    [Convert]::FromBase64String($config.certificate.der))
$fingerprint = $expected.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
if ($fingerprint -cne $config.certificate.thumbprint) { throw 'Certificate fingerprint mismatch.' }
if ($config.mode -eq 'sign') {
    # Never sign with a certificate outside its validity period.
    if ($expected.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or $expected.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow) {
        throw 'Certificate not currently valid.'
    }
    # certificateId looks like https://<vault>.vault.azure.net/certificates/<name>/<version>.
    $uri = [Uri]$config.certificate.certificateId
    $key = Get-OpenAuthenticodeAzKey -Vault $uri.Host.Split('.')[0] -Certificate $uri.AbsolutePath.Split('/')[2] -TokenSource Default
    # Key Vault returns the current certificate version; it must still be the selected certificate.
    if ($key.Certificate.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256) -cne $fingerprint) {
        throw 'Certificate content changed. No signing permitted.'
    }
    $timestampServer = [string]$config.timestampServer
    if ($timestampServer) {
        # Defence in depth: the caller already validated the URL; accept only plain http(s) without credentials.
        $tsaUri = $null
        if (-not [Uri]::TryCreate($timestampServer, [UriKind]::Absolute, [ref]$tsaUri) -or $tsaUri.Scheme -notin @('http', 'https') -or $tsaUri.UserInfo) {
            throw 'Invalid time-stamp server.'
        }
        # A failed time stamp must not block signing: restore the original bytes and sign without counter signature.
        $original = [IO.File]::ReadAllBytes($config.file)
        $report = @{ status = 'GRANTED' }
        try {
            Set-OpenAuthenticodeSignature -LiteralPath $config.file -Key $key -HashAlgorithm $hashAlgorithm -IncludeOption EndCertOnly `
                -TimeStampServer $timestampServer -TimeStampHashAlgorithm $hashAlgorithm
        } catch {
            # The failed attempt may have left a partial signature block; start again from the original.
            [IO.File]::WriteAllBytes($config.file, $original)
            $message = [string]$_.Exception.Message
            $report = @{ status = 'FAILED'; error = $message.Substring(0, [Math]::Min(400, $message.Length)) }
            Set-OpenAuthenticodeSignature -LiteralPath $config.file -Key $key -HashAlgorithm $hashAlgorithm -IncludeOption EndCertOnly
        }
        if ($report.status -eq 'GRANTED') {
            # The time is informational only; failing to read it does not turn a granted time stamp into a failure.
            try {
                $stamp = @(Get-OpenAuthenticodeSignature -LiteralPath $config.file -SkipCertificateCheck)[0].TimeStampInfo
                if ($stamp -and $stamp.Timestamp) { $report.time = ([DateTime]$stamp.Timestamp).ToUniversalTime().ToString('o') }
            } catch { Write-Verbose 'Time-stamp time not readable.' }
        }
        $report | ConvertTo-Json -Compress | Set-Content -LiteralPath $config.timestampResult -Encoding utf8NoBOM
    } else {
        # No time-stamp server configured: plain Authenticode signature.
        # EndCertOnly embeds only the signing certificate, not the CA chain.
        Set-OpenAuthenticodeSignature -LiteralPath $config.file -Key $key -HashAlgorithm $hashAlgorithm -IncludeOption EndCertOnly
    }
} elseif ($config.mode -ne 'verify') { throw 'Invalid operation.' }
# Cryptographic integrity and exact signer identity; CA trust is enforced by the consuming endpoint, not bypassed there.
# Runs after signing as a self-check and on its own in mode "verify".
$signature = @(Get-OpenAuthenticodeSignature -LiteralPath $config.file -SkipCertificateCheck)
if ($signature.Count -ne 1 -or $signature[0].Certificate.GetCertHashString(
        [System.Security.Cryptography.HashAlgorithmName]::SHA256) -cne $fingerprint -or
    $signature[0].HashAlgorithm.Name -ne $hashAlgorithm) { throw 'Signature verification failed.' }

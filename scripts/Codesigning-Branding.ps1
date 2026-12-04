#Requires -Version 7.4

function Get-CodesigningBrandingImages {
    param([string]$BackgroundImagePath, [string]$LogoIconPath)
    foreach ($entry in @(@{ Name = 'background'; Path = $BackgroundImagePath }, @{ Name = 'logo'; Path = $LogoIconPath })) {
        if (-not $entry.Path) { continue }
        $file = Get-Item -LiteralPath $entry.Path -ErrorAction Stop
        if ($file -isnot [IO.FileInfo] -or $file.Length -lt 12 -or $file.Length -gt 5MB) {
            throw 'Branding images must be local files between 12 bytes and 5 MiB.'
        }
        $bytes = [IO.File]::ReadAllBytes($file.FullName)
        $mime = if ([Convert]::ToHexString([byte[]]$bytes[0..7]) -eq '89504E470D0A1A0A') { 'image/png' }
            elseif ($bytes[0] -eq 255 -and $bytes[1] -eq 216 -and $bytes[2] -eq 255) { 'image/jpeg' }
            elseif ([Text.Encoding]::ASCII.GetString($bytes, 0, 4) -eq 'RIFF' -and [Text.Encoding]::ASCII.GetString($bytes, 8, 4) -eq 'WEBP') { 'image/webp' }
            else { throw 'Branding images must be PNG, JPEG or WebP; SVG and HTML are not supported.' }
        [pscustomobject]@{ Name = $entry.Name; Path = $file.FullName; ContentType = $mime; Hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) }
    }
}

function Set-CodesigningBranding {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][guid]$SubscriptionId,
        [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{0,58}[a-zA-Z0-9]$')][string]$WebAppName,
        [string]$BackgroundImagePath,
        [string]$LogoIconPath
    )
    $images = @(Get-CodesigningBrandingImages -BackgroundImagePath $BackgroundImagePath -LogoIconPath $LogoIconPath)
    if (-not $images.Count) { Write-Verbose 'No branding supplied; existing images remain unchanged.'; return }
    if (-not $PSCmdlet.ShouldProcess($WebAppName, 'Upload persistent branding images')) { return }
    $tokenJson = & az account get-access-token --resource 'https://management.azure.com/' --subscription $SubscriptionId -o json
    if ($LASTEXITCODE -ne 0) { throw 'Could not obtain an ARM token for branding upload.' }
    $token = ($tokenJson | ConvertFrom-Json).accessToken
    if (-not $token) { throw 'ARM token for branding upload is missing.' }
    $headers = @{ Authorization = "Bearer $token"; 'If-Match' = '*' }
    $scm = "https://$WebAppName.scm.azurewebsites.net"
    $command = @{ command = 'mkdir -p /home/data/codesigning-branding'; dir = '/home' } | ConvertTo-Json
    $created = Invoke-RestMethod "$scm/api/command" -Method Post -Headers $headers -ContentType 'application/json' -Body $command `
        -HttpVersion 1.1 -ConnectionTimeoutSeconds 30 -OperationTimeoutSeconds 60
    if ($created.ExitCode -ne 0) { throw 'Could not create persistent branding directory.' }
    foreach ($image in $images) {
        $stage = "$($image.Name)-$([guid]::NewGuid().ToString('N'))"
        $null = Invoke-WebRequest "$scm/api/vfs/data/codesigning-branding/$stage" -Method Put -Headers $headers -InFile $image.Path `
            -ContentType $image.ContentType -HttpVersion 1.1 -ConnectionTimeoutSeconds 30 -OperationTimeoutSeconds 120
        $command = @{ command = "mv -f -- $stage $($image.Name)"; dir = '/home/data/codesigning-branding' } | ConvertTo-Json
        $moved = Invoke-RestMethod "$scm/api/command" -Method Post -Headers $headers -ContentType 'application/json' -Body $command `
            -HttpVersion 1.1 -ConnectionTimeoutSeconds 30 -OperationTimeoutSeconds 60
        if ($moved.ExitCode -ne 0) { throw "Branding upload not activated: $($image.Name)." }
        $stored = Invoke-WebRequest "$scm/api/vfs/data/codesigning-branding/$($image.Name)" -Headers $headers `
            -HttpVersion 1.1 -ConnectionTimeoutSeconds 30 -OperationTimeoutSeconds 120
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$stored.Content)) -ne $image.Hash) {
            throw "Persisted branding hash mismatch: $($image.Name)."
        }
        Write-Host "Persistent branding uploaded and verified: $($image.Name)."
    }
}

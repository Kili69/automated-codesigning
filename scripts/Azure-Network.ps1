<#
.SYNOPSIS
Helper functions to plan and validate the private Azure network of the Yeti code signer.

.DESCRIPTION
This file contains pure calculation and validation functions for IPv4 address ranges only.
It does not call Azure and changes nothing. scripts/install-codesigning.ps1 and
test/infrastructure.test.ps1 load it via dot-sourcing:

    . (Join-Path $PSScriptRoot 'Azure-Network.ps1')

The solution uses exactly one dedicated VNet with a private IPv4 /24 range (RFC 1918).
That range is always split into the same three subnets:

    Offset   Size  Key               Azure subnet             Purpose
    +0       /26   App               snet-app                 VNet integration of the web app (App Service)
    +64      /26   PrivateEndpoints  snet-private-endpoints   Private endpoints (Blob, Queue, Key Vault)
    +128     /27   Analysis          snet-analysis            Internal Container Apps environment (analysis and signing jobs)
    +160     /27   -                 -                        Reserved; +192 /26 is unused as well

Before installing, the installer calls Get-NetworkConflicts to check whether the chosen range
overlaps an existing VNet in the subscription. Overlaps would block later peering or VPN
connectivity and are therefore never accepted automatically.

Addresses are handled internally as 32-bit integers (stored as uint64 to avoid overflow):
    a.b.c.d  =>  a * 2^24 + b * 2^16 + c * 2^8 + d
A range is then a closed interval [Start, End], and overlaps reduce to a simple interval comparison.

.EXAMPLE
. .\scripts\Azure-Network.ps1
Get-PilotSubnets '172.16.0.0/24'

Returns App = 172.16.0.0/26, PrivateEndpoints = 172.16.0.64/26, Analysis = 172.16.0.128/27.

.EXAMPLE
Get-NetworkConflicts '10.20.0.0/24' $vnets '<resource ID of vnet-cs-<suffix>>'

Returns one object with NetworkId and Prefix for every foreign VNet whose address space overlaps
10.20.0.0/24. The solution's own VNet (same resource ID) is not reported as a conflict.

.NOTES
AUTHOR        Andreas Lucas
OWNER         Andreas Lucas
CREATED       2026-11-01
LASTMODIFIED  2026-11-11
REQUIREMENTS  PowerShell 7.4 or later (same as scripts/install-codesigning.ps1); no modules, no Azure sign-in
              and no network access needed, because all functions only calculate and validate.

IPv6 prefixes of existing VNets are ignored on purpose because the solution uses IPv4 only.

These fields are kept under .NOTES because PowerShell comment-based help does not know keywords such
as .AUTHOR; an unknown keyword would make Get-Help ignore the whole help block.
#>
Set-StrictMode -Version Latest

<#
.SYNOPSIS
Splits an IPv4 CIDR (for example 172.16.0.0/24) into its start and end address as integers.
.DESCRIPTION
Accepts canonical network addresses only: 172.16.0.0/24 is valid, 172.16.0.5/24 is not because
host bits are set. Leading zeros (for example 010) are rejected because some tools interpret
them as octal.
.OUTPUTS
PSCustomObject with Cidr, Start, End (both inclusive) and Prefix.
#>
function Get-IPv4CidrRange {
    param([Parameter(Mandatory)][string]$Cidr)
    # Coarse format check: four octets and a prefix between 0 and 32.
    if ($Cidr -notmatch '^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$') {
        throw "Invalid IPv4 CIDR: $Cidr"
    }
    $parts = $Cidr.Split('/')
    # Check every octet: range 0-255, no leading zeros.
    $octets = @($parts[0].Split('.') | ForEach-Object {
        if ($_ -match '^0[0-9]' -or [int]$_ -gt 255) { throw "Invalid IPv4 address: $Cidr" }
        [uint64]$_
    })
    # Address as a 32-bit number: a * 2^24 + b * 2^16 + c * 2^8 + d.
    [uint64]$address = $octets[0] * 16777216 + $octets[1] * 65536 + $octets[2] * 256 + $octets[3]
    $prefix = [int]$parts[1]
    # Number of addresses in the network, for example /24 => 2^8 = 256.
    [uint64]$size = [math]::Pow(2, 32 - $prefix)
    # Network address = address rounded down to a multiple of the network size.
    [uint64]$start = $address - ($address % $size)
    if ($start -ne $address) { throw "CIDR must be a canonical network address: $Cidr" }
    [pscustomobject]@{ Cidr = $Cidr; Start = $start; End = $start + $size - 1; Prefix = $prefix }
}

<#
.SYNOPSIS
Tests whether two IPv4 CIDR ranges overlap.
.DESCRIPTION
Two closed intervals [a.Start, a.End] and [b.Start, b.End] overlap exactly when each one starts
before the other one ends. A range fully contained in the other counts as an overlap as well.
.OUTPUTS
System.Boolean
#>
function Test-CidrOverlap {
    param([Parameter(Mandatory)][string]$Left, [Parameter(Mandatory)][string]$Right)
    $a = Get-IPv4CidrRange $Left
    $b = Get-IPv4CidrRange $Right
    return $a.Start -le $b.End -and $b.Start -le $a.End
}

<#
.SYNOPSIS
Ensures that the chosen solution range meets the requirements.
.DESCRIPTION
Requirements: exactly one IPv4 /24 (256 addresses, enough for all subnets) from a private
RFC 1918 range (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16). Public ranges are rejected because
Storage and Key Vault must only be reachable privately.
.OUTPUTS
The result of Get-IPv4CidrRange for the valid range.
#>
function Assert-PilotNetwork {
    param([Parameter(Mandatory)][string]$Cidr)
    $range = Get-IPv4CidrRange $Cidr
    if ($range.Prefix -ne 24) { throw 'This deployment requires an IPv4 /24 network.' }
    # A /24 lies either completely inside an RFC 1918 range or not at all, so an overlap check is sufficient.
    $private = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
    if (-not ($private | Where-Object { Test-CidrOverlap $Cidr $_ })) {
        throw 'The solution network must use a private RFC 1918 address range.'
    }
    return $range
}

<#
.SYNOPSIS
Converts a 32-bit integer back to dotted-decimal notation (a.b.c.d).
.DESCRIPTION
Counterpart of the conversion in Get-IPv4CidrRange: each octet is extracted with a bit shift
(shr 24/16/8/0) and the mask 255.
#>
function ConvertTo-IPv4Address {
    param([Parameter(Mandatory)][uint64]$Address)
    if ($Address -gt 4294967295) { throw 'IPv4 address out of range.' }
    return "$(($Address -shr 24) -band 255).$(($Address -shr 16) -band 255).$(($Address -shr 8) -band 255).$($Address -band 255)"
}

<#
.SYNOPSIS
Splits the solution range (/24) into the three fixed subnets of the solution.
.DESCRIPTION
The split is deterministic so that a repeated installer run produces the same subnets:
    App               Start      /26  (64 addresses)  Web app VNet integration
    PrivateEndpoints  Start+64   /26  (64 addresses)  Private endpoints (Blob, Queue, Key Vault)
    Analysis          Start+128  /27  (32 addresses)  Container Apps environment (analysis, signing)
.OUTPUTS
Hashtable with the keys App, PrivateEndpoints and Analysis (each a CIDR string).
#>
function Get-PilotSubnets {
    param([Parameter(Mandatory)][string]$Cidr)
    $range = Assert-PilotNetwork $Cidr
    return @{
        App = "$(ConvertTo-IPv4Address $range.Start)/26"
        PrivateEndpoints = "$(ConvertTo-IPv4Address ($range.Start + 64))/26"
        Analysis = "$(ConvertTo-IPv4Address ($range.Start + 128))/27"
    }
}

<#
.SYNOPSIS
Finds existing VNets whose address space overlaps the chosen solution range.
.DESCRIPTION
$Networks is the (normalized) VNet list of the subscription as returned to the installer by the
Azure resource query; every element needs id and addressSpace.addressPrefixes.

Special case own VNet ($OwnNetworkId): on a repeated installer run the solution VNet already
exists. It is not a conflict as long as it uses exactly the chosen range. If it uses a different
or an additional address space, the function stops instead of silently reshaping the network.
.OUTPUTS
One PSCustomObject with NetworkId and Prefix per conflict; no output means no conflict.
#>
function Get-NetworkConflicts {
    param(
        [Parameter(Mandatory)][string]$Cidr,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Networks,
        [string]$OwnNetworkId = ''
    )
    $null = Assert-PilotNetwork $Cidr
    foreach ($network in $Networks) {
        foreach ($prefix in $network.addressSpace.addressPrefixes) {
            # IPv6 prefixes cannot overlap an IPv4 range.
            if ($prefix.Contains(':')) { continue }
            if ($network.id -eq $OwnNetworkId) {
                # Own VNet: only allowed if it uses exactly and only the chosen range.
                if ($prefix -ne $Cidr -or @($network.addressSpace.addressPrefixes).Count -ne 1) {
                    throw 'The existing solution VNet uses a different address space. No automatic change is made.'
                }
                continue
            }
            if (Test-CidrOverlap $Cidr $prefix) {
                [pscustomobject]@{ NetworkId = $network.id; Prefix = $prefix }
            }
        }
    }
}

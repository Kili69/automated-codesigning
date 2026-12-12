function Get-CodeSigningGreeting {
    <#
    .SYNOPSIS
        Returns a greeting without accessing files, the network or system settings.
    .PARAMETER Name
        Nonempty name to include in the greeting.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$Name = 'PowerShell'
    )

    "Hello, $Name!"
}

Export-ModuleMember -Function Get-CodeSigningGreeting

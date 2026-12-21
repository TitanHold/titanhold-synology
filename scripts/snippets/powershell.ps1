<#
.SYNOPSIS
    Windows PowerShell 5.1 & 7+ compatible helper snippets for Synology DSM 7.x.
.DESCRIPTION
    Provides read-only DSM API discovery using strict TLS validation by default.
    No PowerShell 7-only syntax is used.
#>

function Test-SynoApiInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$BaseUrl,

        [Parameter(Mandatory = $false)]
        [string]$Query = 'SYNO.API.Auth,SYNO.DSM.Info'
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $trimmed = $BaseUrl.Trim().TrimEnd('/')
    $uri = $null
    if (-not [Uri]::TryCreate($trimmed, [UriKind]::Absolute, [ref]$uri)) {
        throw "Invalid BaseUrl: $BaseUrl"
    }
    if ($uri.Scheme -ne 'https' -and $uri.Scheme -ne 'http') {
        throw "BaseUrl must use https or http scheme."
    }

    $escapedQuery = [Uri]::EscapeDataString($Query)
    $endpoint = "$trimmed/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=$escapedQuery"
    return Invoke-RestMethod -Uri $endpoint -Method Get -TimeoutSec 30
}

function Confirm-SynoSharePath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'Share path cannot be empty.'
    }
    if ($Path -match '\.\.' -or $Path -match '[\r\n]') {
        throw "Unsafe share path rejected: $Path"
    }
    if (-not $Path.StartsWith('/')) {
        throw "DSM FileStation share path must start with '/': $Path"
    }
    return $Path
}

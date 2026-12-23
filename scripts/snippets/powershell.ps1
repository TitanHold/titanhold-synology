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

    if ($BaseUrl -match '[\x00-\x1f\x7f\s]') {
        throw "Invalid BaseUrl: must not contain control characters or whitespace."
    }
    $trimmed = $BaseUrl.TrimEnd('/')
    $uri = $null
    if (-not [Uri]::TryCreate($trimmed, [UriKind]::Absolute, [ref]$uri)) {
        throw "Invalid BaseUrl: $BaseUrl"
    }
    if ($uri.Scheme -ne 'https') {
        throw "BaseUrl must use https scheme."
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo) -or -not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
        throw "BaseUrl must not contain credentials, query strings, or fragments."
    }
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        try {
            $secProto = [Net.ServicePointManager]::SecurityProtocol
            if ([int]$secProto -ne 0) {
                [Net.ServicePointManager]::SecurityProtocol = $secProto -bor [Net.SecurityProtocolType]::Tls12
            }
        } catch {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        }
    }

    $escapedQuery = [Uri]::EscapeDataString($Query)
    $endpoint = "$trimmed/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=$escapedQuery"
    return Invoke-RestMethod -Uri $endpoint -Method Get -TimeoutSec 25 -MaximumRedirection 0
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

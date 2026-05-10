function Invoke-V1IsolateHost {
    <#
    .SYNOPSIS
        Isolate or restore a host via Vision One endpoint response.

    .DESCRIPTION
        Looks up an endpoint by hostname in Vision One, then issues an isolate
        or restore command. Shows current isolation status before acting.

        Secrets required:
          VisionOne_URL      - e.g. https://api.xdr.trendmicro.com
          VisionOne_API_Key  - Vision One API key

    .PARAMETER Hostname
        Hostname to isolate or restore. If omitted, prompts interactively.

    .PARAMETER Restore
        If set, restores isolation instead of isolating.

    .PARAMETER Description
        Reason for the action (logged in Vision One). Default: Incident Response
    #>
    [CmdletBinding()]
    param(
        [string]$Hostname    = '',
        [switch]$Restore,
        [string]$Description = 'Incident Response'
    )

    # =========================================================================
    # AUTH
    # =========================================================================
    $v1Url = $null; $v1Key = $null
    try {
        $v1Url = (Get-Secret -Name 'VisionOne_URL'     -AsPlainText -ErrorAction Stop).TrimEnd('/')
        $v1Key = Get-Secret  -Name 'VisionOne_API_Key' -AsPlainText -ErrorAction Stop
    } catch {
        Write-Host "[V1-Iso] ERROR: VisionOne_URL or VisionOne_API_Key secret not set." -ForegroundColor Red
        return
    }
    $headers = @{ 'Authorization' = "Bearer $v1Key"; 'Content-Type' = 'application/json' }

    function Invoke-V1Api {
        param([string]$Path, [string]$Method = 'GET', [string]$Body = $null, [hashtable]$Query = @{})
        $uri = "$v1Url$Path"
        if ($Query.Count) {
            $qs = ($Query.GetEnumerator() | ForEach-Object { "$($_.Key)=$([Uri]::EscapeDataString($_.Value))" }) -join '&'
            $uri += "?$qs"
        }
        try {
            $p = @{ Uri = $uri; Method = $Method; Headers = $headers }
            if ($Body) { $p['Body'] = $Body }
            return Invoke-RestMethod @p
        } catch { Write-Host "[V1-Iso] API $Path : $_" -ForegroundColor Red; return $null }
    }

    # =========================================================================
    # INTERACTIVE IF NO HOSTNAME
    # =========================================================================
    if (-not $Hostname) {
        Write-Host ""
        Write-Host "  VISION ONE - ENDPOINT ISOLATION" -ForegroundColor Cyan
        $Hostname = (Read-Host "  Hostname to isolate/restore").Trim()
        if (-not $Hostname) { Write-Host "[V1-Iso] No hostname provided." -ForegroundColor Yellow; return }
        $action = (Read-Host "  Action [isolate/restore] (default: isolate)").Trim().ToLower()
        if ($action -eq 'restore') { $Restore = $true }
        $d = (Read-Host "  Reason [$Description]").Trim()
        if ($d) { $Description = $d }
    }

    # =========================================================================
    # LOOK UP ENDPOINT
    # =========================================================================
    Write-Host "[V1-Iso] Looking up endpoint: $Hostname..." -ForegroundColor Cyan
    $resp = Invoke-V1Api -Path '/v3.0/endpointSecurity/endpoints' `
                         -Query @{ endpointName = $Hostname; top = '5' }
    $endpoints = if ($resp -and $resp.items) { $resp.items } else { @() }

    if ($endpoints.Count -eq 0) {
        Write-Host "[V1-Iso] No endpoint found matching '$Hostname'" -ForegroundColor Red
        Write-Host "[V1-Iso] Try a partial name or check spelling." -ForegroundColor Yellow
        return
    }

    # If multiple matches, show list and let user pick
    $ep = $null
    if ($endpoints.Count -eq 1) {
        $ep = $endpoints[0]
    } else {
        Write-Host "[V1-Iso] Multiple matches found:" -ForegroundColor Yellow
        for ($i = 0; $i -lt $endpoints.Count; $i++) {
            $e = $endpoints[$i]
            $name = if ($e.displayName) { $e.displayName } else { $e.agentGuid }
            $iso  = if ($e.eppAgent -and $e.eppAgent.isolationStatus) { $e.eppAgent.isolationStatus } else { 'unknown' }
            Write-Host ("  [$i] {0,-40} IP: {1,-18} Status: {2}" -f $name, $e.ip, $iso) -ForegroundColor Cyan
        }
        $idx = [int](Read-Host "  Select number")
        if ($idx -lt 0 -or $idx -ge $endpoints.Count) { Write-Host "[V1-Iso] Invalid selection." -ForegroundColor Red; return }
        $ep = $endpoints[$idx]
    }

    $epName    = if ($ep.displayName)  { $ep.displayName }  else { $ep.agentGuid }
    $epGuid    = $ep.agentGuid
    $isoStatus = if ($ep.eppAgent -and $ep.eppAgent.isolationStatus) { $ep.eppAgent.isolationStatus } else { 'unknown' }
    $epIP      = if ($ep.ip) { $ep.ip } else { '--' }
    $epOS      = if ($ep.os -and $ep.os.name) { $ep.os.name } else { '--' }

    Write-Host ""
    Write-Host "  Endpoint   : $epName" -ForegroundColor White
    Write-Host "  IP         : $epIP" -ForegroundColor White
    Write-Host "  OS         : $epOS" -ForegroundColor White
    Write-Host "  Agent GUID : $epGuid" -ForegroundColor Gray
    Write-Host "  Iso Status : $isoStatus" -ForegroundColor (if ($isoStatus -eq 'isolated') { 'Red' } else { 'Green' })
    Write-Host ""

    # =========================================================================
    # CONFIRM + ACT
    # =========================================================================
    $actionVerb = if ($Restore) { 'RESTORE' } else { 'ISOLATE' }
    $endpoint   = if ($Restore) { '/v3.0/response/endpoints/restoreIsolation' } `
                  else          { '/v3.0/response/endpoints/isolate' }

    # Sanity checks
    if (-not $Restore -and $isoStatus -eq 'isolated') {
        Write-Host "[V1-Iso] Host is already isolated. Use -Restore to restore it." -ForegroundColor Yellow
        return
    }
    if ($Restore -and $isoStatus -ne 'isolated') {
        Write-Host "[V1-Iso] Host does not appear to be isolated (status: $isoStatus)." -ForegroundColor Yellow
        $confirm = (Read-Host "  Continue anyway? (y/N)").Trim()
        if ($confirm -notmatch '^[yY]$') { return }
    }

    $col = if ($Restore) { 'Green' } else { 'Red' }
    Write-Host "  ACTION: $actionVerb '$epName'" -ForegroundColor $col
    $confirm = (Read-Host "  Confirm? (y/N)").Trim()
    if ($confirm -notmatch '^[yY]$') { Write-Host "[V1-Iso] Cancelled." -ForegroundColor Gray; return }

    $body = @{
        tasks = @(
            @{
                endpointName = $epName
                agentGuid    = $epGuid
                description  = $Description
            }
        )
    } | ConvertTo-Json -Depth 5

    Write-Host "[V1-Iso] Sending $actionVerb command..." -ForegroundColor Cyan
    $result = Invoke-V1Api -Path $endpoint -Method 'POST' -Body $body
    if ($result) {
        Write-Host "[V1-Iso] SUCCESS: $actionVerb command accepted for $epName" -ForegroundColor $col
        if (-not $Restore) {
            Write-Host "[V1-Iso] Host will be cut off from the network within ~30 seconds." -ForegroundColor Yellow
            Write-Host "[V1-Iso] Run again with -Restore to reconnect when ready." -ForegroundColor Gray
        } else {
            Write-Host "[V1-Iso] Host network access will be restored within ~30 seconds." -ForegroundColor Green
        }
    }
    Write-Host ""
}

function Invoke-V1BlockIOC {
    <#
    .SYNOPSIS
        Push IOCs (IP, domain, URL, hash) to Vision One suspicious objects for immediate blocking.

    .DESCRIPTION
        Adds one or more indicators to the Vision One Suspicious Object list with
        scanAction=block. Accepts interactive input, a single value via parameters,
        or a CSV file with columns: Type, Value, Description.

        IOC types: ip, domain, url, fileSha256, fileSha1, senderMailAddress

        Secrets required:
          VisionOne_URL      - e.g. https://api.xdr.trendmicro.com
          VisionOne_API_Key  - Vision One API key

    .PARAMETER Type
        IOC type: ip, domain, url, fileSha256, fileSha1, senderMailAddress

    .PARAMETER Value
        The IOC value to block.

    .PARAMETER Description
        Reason / context for blocking this IOC.

    .PARAMETER CsvPath
        Path to CSV file with columns Type, Value, Description.
        If provided, all rows are submitted as a batch.

    .PARAMETER RiskLevel
        Risk level to assign: high, medium, low. Default: high

    .PARAMETER LogOnly
        If set, uses scanAction=log instead of block (observe without blocking).

    .PARAMETER ListCurrent
        If set, lists current suspicious objects and exits.
    #>
    [CmdletBinding()]
    param(
        [string]$Type        = '',
        [string]$Value       = '',
        [string]$Description = '',
        [string]$CsvPath     = '',
        [string]$RiskLevel   = 'high',
        [switch]$LogOnly,
        [switch]$ListCurrent
    )

    # =========================================================================
    # AUTH
    # =========================================================================
    $v1Url = $null; $v1Key = $null
    try {
        $v1Url = (Get-Secret -Name 'VisionOne_URL'     -AsPlainText -ErrorAction Stop).TrimEnd('/')
        $v1Key = Get-Secret  -Name 'VisionOne_API_Key' -AsPlainText -ErrorAction Stop
    } catch {
        Write-Host "[V1-Block] ERROR: VisionOne_URL or VisionOne_API_Key secret not set." -ForegroundColor Red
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
        } catch { Write-Host "[V1-Block] API $Path : $_" -ForegroundColor Red; return $null }
    }

    $validTypes = @('ip','domain','url','fileSha256','fileSha1','senderMailAddress')
    $scanAction = if ($LogOnly) { 'log' } else { 'block' }

    # =========================================================================
    # LIST CURRENT
    # =========================================================================
    if ($ListCurrent) {
        Write-Host "[V1-Block] Fetching current suspicious objects..." -ForegroundColor Cyan
        $resp = Invoke-V1Api -Path '/v3.0/threatintel/suspiciousObjects'
        if (-not $resp) { return }
        $items = if ($resp.items) { $resp.items } else { @() }
        Write-Host ""
        Write-Host ("  {0,-15} {1,-45} {2,-10} {3}" -f "TYPE","VALUE","ACTION","DESCRIPTION") -ForegroundColor Cyan
        Write-Host ("  " + "-"*100) -ForegroundColor DarkGray
        foreach ($i in $items) {
            $col = if ($i.scanAction -eq 'block') { 'Red' } else { 'Yellow' }
            Write-Host ("  {0,-15} {1,-45} {2,-10} {3}" -f $i.type, $i.value, $i.scanAction, $i.description) -ForegroundColor $col
        }
        Write-Host ""
        Write-Host "  Total: $($items.Count) suspicious objects" -ForegroundColor Gray
        return
    }

    # =========================================================================
    # BUILD IOC LIST
    # =========================================================================
    $iocList = [System.Collections.Generic.List[hashtable]]::new()

    if ($CsvPath) {
        # CSV mode
        if (-not (Test-Path $CsvPath)) { Write-Host "[V1-Block] CSV not found: $CsvPath" -ForegroundColor Red; return }
        $rows = Import-Csv $CsvPath -ErrorAction SilentlyContinue
        foreach ($row in $rows) {
            $t = if ($row.Type)  { $row.Type.Trim() }        else { '' }
            $v = if ($row.Value) { $row.Value.Trim() }       else { '' }
            $d = if ($row.Description) { $row.Description.Trim() } else { 'IOC Block' }
            if ($t -and $v -and $t -in $validTypes) {
                $iocList.Add(@{ type=$t; value=$v; description=$d })
            }
        }
        Write-Host "[V1-Block] Loaded $($iocList.Count) IOCs from CSV" -ForegroundColor Cyan
    } elseif ($Type -and $Value) {
        # Parameter mode
        if ($Type -notin $validTypes) {
            Write-Host "[V1-Block] Invalid type '$Type'. Valid: $($validTypes -join ', ')" -ForegroundColor Red; return
        }
        $iocList.Add(@{ type=$Type; value=$Value; description=$(if ($Description) { $Description } else { 'IOC Block' }) })
    } else {
        # Interactive mode
        Write-Host ""
        Write-Host "  VISION ONE - BLOCK IOC" -ForegroundColor Cyan
        Write-Host "  Valid types: $($validTypes -join ', ')" -ForegroundColor Gray
        Write-Host "  Enter blank value to finish." -ForegroundColor Gray
        Write-Host ""
        while ($true) {
            $t = (Read-Host "  IOC Type").Trim().ToLower()
            if (-not $t) { break }
            if ($t -notin $validTypes) {
                Write-Host "  Invalid type. Choose from: $($validTypes -join ', ')" -ForegroundColor Red
                continue
            }
            $v = (Read-Host "  IOC Value").Trim()
            if (-not $v) { break }
            $d = (Read-Host "  Description [IOC Block]").Trim()
            if (-not $d) { $d = 'IOC Block' }
            $iocList.Add(@{ type=$t; value=$v; description=$d })
            Write-Host "  Added. Enter another or leave blank to submit." -ForegroundColor Green
        }
    }

    if ($iocList.Count -eq 0) { Write-Host "[V1-Block] No IOCs to submit." -ForegroundColor Yellow; return }

    # =========================================================================
    # SUBMIT
    # =========================================================================
    $expiry = (Get-Date).ToUniversalTime().AddDays(90).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $objects = $iocList | ForEach-Object {
        @{
            type            = $_.type
            value           = $_.value
            scanAction      = $scanAction
            riskLevel       = $RiskLevel
            expiredDateTime = $expiry
            description     = $_.description
        }
    }

    $body = @{ objects = @($objects) } | ConvertTo-Json -Depth 5

    Write-Host ""
    Write-Host "[V1-Block] Submitting $($iocList.Count) IOC(s) as '$scanAction' (risk: $RiskLevel)..." -ForegroundColor Cyan
    $resp = Invoke-V1Api -Path '/v3.0/threatintel/suspiciousObjects' -Method 'POST' -Body $body
    if ($resp) {
        Write-Host "[V1-Block] SUCCESS - IOCs added to suspicious objects list" -ForegroundColor Green
        foreach ($ioc in $iocList) {
            Write-Host ("  [{0}] {1}" -f $ioc.type.ToUpper(), $ioc.value) -ForegroundColor (if ($scanAction -eq 'block') { 'Red' } else { 'Yellow' })
        }
    }
    Write-Host ""
}

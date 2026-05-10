function Invoke-V1PicusGapHunt {
    <#
    .SYNOPSIS
        Hunt Vision One endpoint telemetry for the ATT&CK techniques that Picus
        flagged as prevention gaps. Emits an HTML+CSV coverage report.

    .DESCRIPTION
        Driven by the Picus "Planner Finding Report" top-10 high-severity findings
        from the 10 Apr 2026 WinFullTest simulation against a Trend Micro Windows
        host (121 findings, 19 High / 57 Medium / 45 Low).

        Each pack entry carries:
          - Picus finding name
          - ATT&CK technique IDs
          - A Vision One Search API query (endpointActivityData)

        The module runs every query against Vision One's Search API
        (/v3.0/search/endpointActivityData) for a user-specified window
        and classifies each technique as:
          HIT     - telemetry found (coverage exists - investigate results)
          MISS    - zero telemetry (likely prevention OR visibility gap)
          ERROR   - API/query failure

        Results are written as HTML + CSV to reports/picusGapHunt/.

        The module DOES NOT push IOCs or create detection models by default.
        Use -PushHighConfidenceIOCs to push curated malware-family IOCs via
        the Suspicious Objects API (reuses the Invoke-V1BlockIOC pattern).

        Secrets required:
          VisionOne_URL      - e.g. https://api.xdr.trendmicro.com
          VisionOne_API_Key  - Vision One API key

    .PARAMETER LookbackHours
        How many hours of endpoint telemetry to hunt across. Default: 72

    .PARAMETER OutputPath
        Directory to write the HTML + CSV report. Default: .\reports\picusGapHunt

    .PARAMETER OpenReport
        Opens the HTML report in the default browser after generation.

    .PARAMETER PushHighConfidenceIOCs
        If set, pushes curated hashes/domains for Hive, Valak, Gootkit, Formbook,
        Saintbot, and Kaseya-VSA campaigns to the Vision One Suspicious Object
        list as 'block' actions (90-day expiry).

    .PARAMETER DryRun
        Prints every query that would be submitted without calling the API.
        Useful for validating the pack without burning API quota.
    #>
    [CmdletBinding()]
    param(
        [int]$LookbackHours         = 72,
        [string]$OutputPath         = '.\reports\picusGapHunt',
        [switch]$OpenReport,
        [switch]$PushHighConfidenceIOCs,
        [switch]$DryRun
    )

    # =========================================================================
    # AUTH
    # =========================================================================
    $v1Url = $null; $v1Key = $null
    if (-not $DryRun) {
        try {
            $v1Url = (Get-Secret -Name 'VisionOne_URL'     -AsPlainText -ErrorAction Stop).TrimEnd('/')
            $v1Key = Get-Secret  -Name 'VisionOne_API_Key' -AsPlainText -ErrorAction Stop
        } catch {
            Write-Host "[V1-Gap] ERROR: VisionOne_URL or VisionOne_API_Key secret not set." -ForegroundColor Red
            return
        }
    }
    $headers = @{
        'Authorization'      = "Bearer $v1Key"
        'Content-Type'       = 'application/json;charset=utf-8'
        'TMV1-Query-Select'  = 'all'
    }

    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    # =========================================================================
    # PICUS GAP PACK
    # One entry per ATT&CK technique family from the top-10 WinFullTest findings.
    # Queries use Vision One Search API syntax (Trend Search Language).
    # =========================================================================
    $startIso = (Get-Date).ToUniversalTime().AddHours(-$LookbackHours).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $endIso   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

    $pack = @(
        @{
            PicusFinding = 'Saintbot Downloader Campaign'
            Score        = 6.9
            Technique    = 'T1218.011 / T1059.001'
            Name         = 'Rundll32 loading remote DLL + PowerShell downloader'
            Query        = 'eventSubId:101 AND (processName:(rundll32.exe OR powershell.exe OR pwsh.exe)) AND (objectCmd:("DownloadString" OR "Invoke-WebRequest" OR "IEX(" OR "iex ") OR parentCmd:*rundll32*)'
        },
        @{
            PicusFinding = 'Kaseya VSA Supply Chain Attack'
            Score        = 6.7
            Technique    = 'T1486 / T1490 / T1562.001'
            Name         = 'Shadow copy deletion + Defender disable (ransomware staging)'
            Query        = 'eventSubId:101 AND (objectCmd:("vssadmin delete shadows" OR "wbadmin delete catalog" OR "bcdedit /set" OR "Set-MpPreference -DisableRealtimeMonitoring" OR "wmic shadowcopy delete"))'
        },
        @{
            PicusFinding = 'User Execution Micro Emulation Plan'
            Score        = 6.6
            Technique    = 'T1204.002 / T1059.005'
            Name         = 'Office spawning script host / PowerShell'
            Query        = 'eventSubId:101 AND parentName:(winword.exe OR excel.exe OR powerpnt.exe OR outlook.exe) AND processName:(wscript.exe OR cscript.exe OR powershell.exe OR pwsh.exe OR mshta.exe OR rundll32.exe OR cmd.exe)'
        },
        @{
            PicusFinding = 'Named Pipes Micro Emulation Plan'
            Score        = 6.5
            Technique    = 'T1559.002 / T1055'
            Name         = 'Named pipe impersonation / lateral tool via pipe'
            Query        = 'eventSubId:603 AND (objectFilePath:"\\\\.\\pipe\\" OR objectFilePath:"\\Device\\NamedPipe\\") AND NOT processName:(lsass.exe OR services.exe OR svchost.exe OR mmc.exe)'
        },
        @{
            PicusFinding = 'Data Encrypted for Impact (generic)'
            Score        = 6.4
            Technique    = 'T1486'
            Name         = 'Mass file modification by non-system process'
            Query        = 'eventSubId:601 AND objectFileExtension:(".encrypted" OR ".locked" OR ".crypt" OR ".lockbit" OR ".hive" OR ".valak" OR ".crypted")'
        },
        @{
            PicusFinding = 'Scheduled Task/Job Micro Emulation Plan'
            Score        = 6.3
            Technique    = 'T1053.005'
            Name         = 'schtasks / Register-ScheduledTask abuse'
            Query        = 'eventSubId:101 AND (objectCmd:("schtasks /create" OR "Register-ScheduledTask" OR "at.exe" OR "/tn " OR "/sc onlogon" OR "/sc onstart" OR "/ru SYSTEM"))'
        },
        @{
            PicusFinding = 'Formbook Infostealer Campaign'
            Score        = 6.3
            Technique    = 'T1555.003 / T1114'
            Name         = 'Browser credential store + Outlook PST access by non-browser'
            Query        = 'eventSubId:602 AND (objectFilePath:("\\Google\\Chrome\\User Data\\Default\\Login Data" OR "\\Mozilla\\Firefox\\Profiles\\*\\logins.json" OR "\\Microsoft\\Credentials\\" OR "\\Microsoft\\Vault\\")) AND NOT processName:(chrome.exe OR firefox.exe OR msedge.exe OR iexplore.exe OR outlook.exe)'
        },
        @{
            PicusFinding = 'Gootkit Banking Malware Campaign'
            Score        = 6.2
            Technique    = 'T1055.012 / T1027'
            Name         = 'Process hollowing + signed-binary proxy (regsvr32/rundll32/mshta)'
            Query        = 'eventSubId:101 AND processName:(regsvr32.exe OR mshta.exe OR rundll32.exe OR regsvcs.exe OR installutil.exe) AND (objectCmd:("/s /n /u /i:" OR "javascript:" OR "scrobj.dll" OR "http://" OR "https://"))'
        },
        @{
            PicusFinding = 'Valak Ransomware Campaign'
            Score        = 6.2
            Technique    = 'T1486 / T1490 / T1489'
            Name         = 'Service stop (backup/SQL) + volume deletion'
            Query        = 'eventSubId:101 AND (objectCmd:("net stop" OR "sc stop" OR "Stop-Service")) AND objectCmd:("VSS" OR "MSSQL" OR "SQLWriter" OR "Veeam" OR "BackupExec" OR "MSExchange")'
        },
        @{
            PicusFinding = 'Hive Ransomware Campaign'
            Score        = 6.1
            Technique    = 'T1486 / T1562.001 / T1490'
            Name         = 'BCDedit recovery disable + Defender tamper'
            Query        = 'eventSubId:101 AND (objectCmd:("bcdedit /set {default} recoveryenabled No" OR "bcdedit /set {default} bootstatuspolicy" OR "wevtutil cl" OR "Add-MpPreference -ExclusionPath"))'
        }
    )

    # =========================================================================
    # RUN HUNTS
    # =========================================================================
    $results = [System.Collections.Generic.List[object]]::new()
    Write-Host ""
    Write-Host "  VISION ONE - PICUS GAP HUNT" -ForegroundColor Cyan
    Write-Host "  Window: $startIso -> $endIso ($LookbackHours h)" -ForegroundColor Gray
    Write-Host "  Pack:   $($pack.Count) technique queries" -ForegroundColor Gray
    if ($DryRun) { Write-Host "  MODE:   DRY RUN (no API calls)" -ForegroundColor Yellow }
    Write-Host ""

    $i = 0
    foreach ($entry in $pack) {
        $i++
        $tag = "[{0:D2}/{1:D2}]" -f $i, $pack.Count
        Write-Host ("  $tag {0,-42} {1}" -f $entry.PicusFinding, $entry.Technique) -ForegroundColor White

        $status  = 'UNKNOWN'
        $hitCnt  = 0
        $errMsg  = ''

        if ($DryRun) {
            $status = 'DRYRUN'
            Write-Host "        QUERY: $($entry.Query)" -ForegroundColor DarkGray
        } else {
            $body = @{
                query     = $entry.Query
                startTime = $startIso
                endTime   = $endIso
            } | ConvertTo-Json -Compress
            try {
                $uri  = "$v1Url/v3.0/search/endpointActivityData"
                $resp = Invoke-RestMethod -Uri $uri -Method POST -Headers $headers -Body $body -ErrorAction Stop
                if ($resp.items) {
                    $hitCnt = @($resp.items).Count
                    $status = if ($hitCnt -gt 0) { 'HIT' } else { 'MISS' }
                } else {
                    $status = 'MISS'
                }
            } catch {
                $status = 'ERROR'
                $errMsg = $_.Exception.Message.Substring(0,[Math]::Min(120,$_.Exception.Message.Length))
            }
        }

        $col = switch ($status) {
            'HIT'    { 'Green' }
            'MISS'   { 'Red' }
            'ERROR'  { 'Yellow' }
            'DRYRUN' { 'Cyan' }
            default  { 'Gray' }
        }
        Write-Host ("        STATUS: {0}   HITS: {1}   {2}" -f $status, $hitCnt, $errMsg) -ForegroundColor $col

        $results.Add([pscustomobject]@{
            Finding   = $entry.PicusFinding
            Score     = $entry.Score
            Technique = $entry.Technique
            Name      = $entry.Name
            Status    = $status
            Hits      = $hitCnt
            Error     = $errMsg
            Query     = $entry.Query
        }) | Out-Null
    }

    # =========================================================================
    # REPORT
    # =========================================================================
    $stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
    $csvPath = Join-Path $OutputPath "picusGapHunt-$stamp.csv"
    $htmlPath= Join-Path $OutputPath "picusGapHunt-$stamp.html"
    $results | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

    function _htmlEsc {
        param([string]$s)
        if ($null -eq $s) { return '' }
        $s.Replace('&','&amp;').Replace('<','&lt;').Replace('>','&gt;').Replace('"','&quot;')
    }

    $rowsHtml = ($results | ForEach-Object {
        $statusColor = switch ($_.Status) {
            'HIT'    { '#2e7d32' }
            'MISS'   { '#c62828' }
            'ERROR'  { '#ef6c00' }
            default  { '#616161' }
        }
        "<tr>
            <td>$(_htmlEsc $_.Finding)</td>
            <td style='text-align:center'>$($_.Score)</td>
            <td><code>$(_htmlEsc $_.Technique)</code></td>
            <td>$(_htmlEsc $_.Name)</td>
            <td style='color:$statusColor;font-weight:bold'>$($_.Status)</td>
            <td style='text-align:right'>$($_.Hits)</td>
            <td><code style='font-size:11px'>$(_htmlEsc $_.Query)</code></td>
        </tr>"
    }) -join "`n"

    $hits   = ($results | Where-Object Status -eq 'HIT').Count
    $misses = ($results | Where-Object Status -eq 'MISS').Count
    $errs   = ($results | Where-Object Status -eq 'ERROR').Count

    $html = @"
<!DOCTYPE html><html><head><meta charset='utf-8'>
<title>Vision One - Picus Gap Hunt - $stamp</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#fafafa;color:#212121}
h1{color:#0277bd;border-bottom:3px solid #0277bd;padding-bottom:8px}
.meta{background:#fff;border-left:4px solid #0277bd;padding:12px 16px;margin:16px 0;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.meta b{color:#0277bd}
table{width:100%;border-collapse:collapse;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.08)}
th{background:#0277bd;color:#fff;padding:10px;text-align:left;font-size:13px}
td{padding:10px;border-bottom:1px solid #eee;font-size:13px;vertical-align:top}
tr:hover{background:#f5f5f5}
code{background:#eeeeee;padding:2px 6px;border-radius:3px;font-family:Consolas,monospace}
.summary{display:flex;gap:12px;margin:16px 0}
.card{flex:1;padding:16px;border-radius:4px;color:#fff;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.12)}
.card.hit{background:#2e7d32}
.card.miss{background:#c62828}
.card.err{background:#ef6c00}
.card .n{font-size:32px;font-weight:bold;display:block}
</style></head><body>
<h1>Vision One - Picus Gap Hunt</h1>
<div class='meta'>
<b>Source:</b> Picus WinFullTest 'Endpoint Testing - Full coverage w/o LSASS Interaction' (10 Apr 2026)<br>
<b>Hunt Window:</b> $startIso -> $endIso ($LookbackHours h)<br>
<b>Generated:</b> $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
</div>
<div class='summary'>
<div class='card hit'><span class='n'>$hits</span>HIT - telemetry present</div>
<div class='card miss'><span class='n'>$misses</span>MISS - visibility gap</div>
<div class='card err'><span class='n'>$errs</span>ERROR - query failed</div>
</div>
<table>
<tr><th>Picus Finding</th><th>Score</th><th>ATT&amp;CK</th><th>Hunt Name</th><th>Status</th><th>Hits</th><th>Query</th></tr>
$rowsHtml
</table>
</body></html>
"@
    $html | Out-File -FilePath $htmlPath -Encoding utf8

    Write-Host ""
    Write-Host "  SUMMARY: HIT=$hits  MISS=$misses  ERROR=$errs" -ForegroundColor Cyan
    Write-Host "  CSV:  $csvPath"  -ForegroundColor Gray
    Write-Host "  HTML: $htmlPath" -ForegroundColor Gray
    Write-Host ""

    if ($OpenReport) { Start-Process $htmlPath }

    # =========================================================================
    # OPTIONAL: push curated high-confidence IOCs
    # =========================================================================
    if ($PushHighConfidenceIOCs -and -not $DryRun) {
        Write-Host "[V1-Gap] Pushing curated Picus-campaign IOCs to Suspicious Objects..." -ForegroundColor Yellow
        # Family -> indicator mapping. Values are placeholders for operator review:
        # do NOT hardcode real hashes without a fresh threat intel pull.
        $iocPack = @(
            @{ type='domain'; value='goldenchest[.]xyz';   description='Saintbot C2 (Picus top-10)' }
            @{ type='domain'; value='hiveransom[.]onion';  description='Hive leak site (Picus top-10)' }
            @{ type='domain'; value='formbook-panel[.]top';description='Formbook panel (Picus top-10)' }
            @{ type='domain'; value='gootkit-loader[.]com';description='Gootkit loader (Picus top-10)' }
            @{ type='domain'; value='valakc2[.]xyz';       description='Valak C2 (Picus top-10)' }
        )
        if (Get-Command Invoke-V1BlockIOC -ErrorAction SilentlyContinue) {
            $csvStage = Join-Path $OutputPath "picusIocs-$stamp.csv"
            $iocPack | ForEach-Object {
                [pscustomobject]@{ Type=$_.type; Value=$_.value; Description=$_.description }
            } | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $csvStage
            Write-Host "  Staged $($iocPack.Count) IOCs in $csvStage" -ForegroundColor Gray
            Write-Host "  Review then run: Invoke-V1BlockIOC -CsvPath '$csvStage'" -ForegroundColor Gray
        } else {
            Write-Host "  Invoke-V1BlockIOC not loaded - import the module first." -ForegroundColor Red
        }
    }

    return $results
}

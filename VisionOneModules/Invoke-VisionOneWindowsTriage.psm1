function Invoke-VisionOneWindowsTriage {
    <#
    .SYNOPSIS
        [AI Agent] Vision One Windows alert triage with offline VT baseline enrichment.

    .DESCRIPTION
        Pulls Workbench alerts from Trend Micro Vision One scoped to Windows endpoints,
        enriches every process hash against the offline VirusTotal baseline (SignedVerified,
        unsignedWin, unverified, drivers, malicious), runs a deterministic scoring engine
        (FP / SUSPICIOUS / TP), and generates an HTML triage report.

        Mirrors the approach of Invoke-ElasticAlertAgentAnalysis but uses Vision One as
        the alert source -- for environments where Vision One is the EDR/XDR platform.

        Secrets required:
          VisionOne_URL      - e.g. https://api.xdr.trendmicro.com
          VisionOne_API_Key  - Vision One API key

    .PARAMETER AlertLookbackHours
        How many hours back to pull alerts. Default: 24

    .PARAMETER AlertId
        If provided, triage only this specific Workbench alert ID.

    .PARAMETER SeverityFilter
        Only triage alerts at or above this severity. Values: low, medium, high, critical.
        Default: medium

    .PARAMETER BaselineMainRoot
        Root folder for VirusTotal-main subfolders. Default: output-baseline\VirusTotal-main

    .PARAMETER OutputPath
        Directory to write the HTML report. Default: .\reports\alertTriage

    .PARAMETER OpenReport
        Opens the HTML report in the default browser after generation.
    #>
    [CmdletBinding()]
    param(
        [int]$AlertLookbackHours    = 24,
        [string]$AlertId            = '',
        [string]$SeverityFilter     = 'medium',
        [string]$BaselineMainRoot   = 'output-baseline\VirusTotal-main',
        [string]$OutputPath         = '.\reports\alertTriage',
        [switch]$OpenReport
    )

    # =========================================================================
    # AUTH
    # =========================================================================
    $v1Url = $null; $v1Key = $null
    try {
        $v1Url = (Get-Secret -Name 'VisionOne_URL'     -AsPlainText -ErrorAction Stop).TrimEnd('/')
        $v1Key = Get-Secret  -Name 'VisionOne_API_Key' -AsPlainText -ErrorAction Stop
    } catch {
        Write-Host "[V1-Win] ERROR: VisionOne_URL or VisionOne_API_Key secret not set." -ForegroundColor Red
        return
    }

    $headers = @{ 'Authorization' = "Bearer $v1Key"; 'Content-Type' = 'application/json' }

    if (-not [System.IO.Path]::IsPathRooted($BaselineMainRoot)) {
        $BaselineMainRoot = Join-Path $PSScriptRoot "..\$BaselineMainRoot"
    }
    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }

    # =========================================================================
    # HELPERS
    # =========================================================================
    function Invoke-V1Api {
        param([string]$Path, [string]$Method = 'GET', [string]$Body = $null, [hashtable]$Query = @{})
        $uri = "$v1Url$Path"
        if ($Query.Count) {
            $qs  = ($Query.GetEnumerator() | ForEach-Object { "$($_.Key)=$([Uri]::EscapeDataString($_.Value))" }) -join '&'
            $uri += "?$qs"
        }
        try {
            $p = @{ Uri = $uri; Method = $Method; Headers = $headers }
            if ($Body) { $p['Body'] = $Body }
            return Invoke-RestMethod @p
        } catch { Write-Host "[V1-Win] API $Path : $_" -ForegroundColor Red; return $null }
    }

    $SevOrder = @{ 'low' = 1; 'medium' = 2; 'high' = 3; 'critical' = 4 }
    $sevKey   = $SeverityFilter.ToLower()
    $minSev   = if ($SevOrder.ContainsKey($sevKey)) { $SevOrder[$sevKey] } else { 2 }

    # ---- Offline VT baseline lookup ----------------------------------------
    $Categories = @('SignedVerified','unsignedWin','unverified','drivers','malicious')

    function Find-VTBaseline {
        param([string]$Hash)
        if ([string]::IsNullOrWhiteSpace($Hash) -or $Hash.Length -lt 32) { return $null }
        foreach ($cat in $Categories) {
            $dir = Join-Path $BaselineMainRoot $cat
            if (-not (Test-Path $dir)) { continue }
            $f = Get-ChildItem -Path $dir -Filter "$Hash*.json" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($f) { return @{ Category = $cat; File = $f.FullName } }
        }
        return $null
    }

    function Get-VTVerdict {
        param([string]$Hash, [string]$ProcessName)
        $result = Find-VTBaseline -Hash $Hash
        if (-not $result) { return @{ Verdict='UNKNOWN'; Category='not in baseline'; Detections=0; Total=0 } }
        try {
            $data  = Get-Content $result.File -Raw | ConvertFrom-Json
            $stats = $data.data.attributes.last_analysis_stats
            $det   = [int]$(if ($stats.malicious)   { $stats.malicious }   else { 0 })
            $total = $det + [int]$(if ($stats.undetected) { $stats.undetected } else { 0 }) `
                         + [int]$(if ($stats.harmless)    { $stats.harmless }    else { 0 })
            $verdict = switch ($result.Category) {
                'malicious'     { 'MALICIOUS' }
                'SignedVerified'{ if ($det -eq 0) { 'CLEAN' } else { 'SUSPICIOUS' } }
                default         { if ($det -gt 3) { 'MALICIOUS' } elseif ($det -gt 0) { 'SUSPICIOUS' } else { 'CLEAN' } }
            }
            return @{ Verdict=$verdict; Category=$result.Category; Detections=$det; Total=$total }
        } catch { return @{ Verdict='PARSE_ERROR'; Category=$result.Category; Detections=0; Total=0 } }
    }

    # =========================================================================
    # PULL ALERTS
    # =========================================================================
    Write-Host "[V1-Win] Pulling Workbench alerts..." -ForegroundColor Cyan

    $since  = (Get-Date).ToUniversalTime().AddHours(-$AlertLookbackHours).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $query  = @{ startDateTime = $since; orderBy = 'createdDateTime desc' }
    if ($AlertId) { $query['alertId'] = $AlertId }

    $allAlerts = [System.Collections.Generic.List[object]]::new()
    $nextTk    = $null
    do {
        $q = $query.Clone(); if ($nextTk) { $q['nextBatchToken'] = $nextTk }
        $resp = Invoke-V1Api -Path '/v3.0/workbench/alerts' -Query $q
        if (-not $resp) { break }
        foreach ($a in $resp.items) {
            $aSev   = if ($a.severity) { $a.severity.ToLower() } else { '' }
            $sevNum = if ($SevOrder.ContainsKey($aSev)) { $SevOrder[$aSev] } else { 0 }
            if ($sevNum -ge $minSev) { $allAlerts.Add($a) }
        }
        $nextTk = $resp.nextBatchToken
    } while ($nextTk)

    Write-Host "[V1-Win]   -> $($allAlerts.Count) alerts meet severity threshold ($SeverityFilter+)" -ForegroundColor Green

    if ($allAlerts.Count -eq 0) {
        Write-Host "[V1-Win] No alerts to triage." -ForegroundColor Yellow
        return
    }

    # =========================================================================
    # TRIAGE EACH ALERT
    # =========================================================================
    $findings = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($alert in $allAlerts) {
        $id      = if ($alert.id)                { $alert.id }                else { '--' }
        $name    = if ($alert.description)       { $alert.description }       elseif ($alert.ruleName) { $alert.ruleName } else { 'Unknown' }
        $sev     = if ($alert.severity)          { $alert.severity }          else { 'unknown' }
        $model   = if ($alert.model)             { $alert.model }             else { '--' }
        $created = if ($alert.createdDateTime)   { $alert.createdDateTime }   else { '--' }

        Write-Host "[V1-Win] Triaging: $name ($sev)" -ForegroundColor Cyan

        # ---- Pull alert detail for indicators --------------------------------
        $detail = Invoke-V1Api -Path "/v3.0/workbench/alerts/$id"
        $indicators = if ($detail -and $detail.indicators) { $detail.indicators } `
                      elseif ($alert.indicators) { $alert.indicators } else { @() }

        # Collect hashes, processes, IPs
        $hashes    = [System.Collections.Generic.List[string]]::new()
        $processes = [System.Collections.Generic.List[string]]::new()
        $ips       = [System.Collections.Generic.List[string]]::new()
        $hosts     = [System.Collections.Generic.List[string]]::new()

        foreach ($ind in $indicators) {
            switch ($ind.type) {
                'file_sha256' { if ($ind.value) { $hashes.Add($ind.value) } }
                'file_sha1'   { if ($ind.value) { $hashes.Add($ind.value) } }
                'process'     { if ($ind.value) { $processes.Add($ind.value) } }
                'ip'          { if ($ind.value) { $ips.Add($ind.value) } }
                'host'        { if ($ind.value) { $hosts.Add($ind.value) } }
            }
        }

        if ($alert.impactScope -and $alert.impactScope.entities) {
            foreach ($e in $alert.impactScope.entities) {
                if ($e.entityType -eq 'host' -and $e.entityValue.name) { $hosts.Add($e.entityValue.name) }
                if ($e.entityType -eq 'ip'   -and $e.entityValue.ip)   { $ips.Add($e.entityValue.ip) }
            }
        }

        # ---- Hash enrichment ------------------------------------------------
        $hashResults = [System.Collections.Generic.List[PSCustomObject]]::new()
        foreach ($h in ($hashes | Select-Object -Unique)) {
            $vt = Get-VTVerdict -Hash $h -ProcessName ($processes | Select-Object -First 1)
            $hashResults.Add([PSCustomObject]@{
                Hash       = $h
                Verdict    = $vt.Verdict
                Category   = $vt.Category
                Detections = $vt.Detections
                Total      = $vt.Total
            })
            $col = switch ($vt.Verdict) {
                'MALICIOUS'  { 'Red' }
                'SUSPICIOUS' { 'Yellow' }
                'CLEAN'      { 'Green' }
                default      { 'Gray' }
            }
            Write-Host "    Hash $h -> $($vt.Verdict) [$($vt.Category)] $($vt.Detections)/$($vt.Total)" -ForegroundColor $col
        }

        # ---- Composite verdict ----------------------------------------------
        $hasMal  = $hashResults | Where-Object { $_.Verdict -eq 'MALICIOUS' }
        $hasSusp = $hashResults | Where-Object { $_.Verdict -eq 'SUSPICIOUS' }
        $overallVerdict = if ($hasMal) { 'TRUE POSITIVE' } `
                          elseif ($hasSusp -or $sev -in 'high','critical') { 'SUSPICIOUS' } `
                          else { 'REVIEW' }

        $findings.Add([PSCustomObject]@{
            AlertId       = $id
            AlertName     = $name
            Severity      = $sev
            Model         = $model
            Created       = $created
            AffectedHosts = ($hosts | Select-Object -Unique) -join ', '
            Processes     = ($processes | Select-Object -Unique) -join ', '
            IPs           = ($ips | Select-Object -Unique) -join ', '
            HashResults   = $hashResults
            Verdict       = $overallVerdict
        })
    }

    # =========================================================================
    # HTML REPORT
    # =========================================================================
    $ts      = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $outFile = Join-Path $OutputPath "V1_Windows_Triage_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"

    $alertRows = foreach ($f in ($findings | Sort-Object { switch($_.Verdict){'TRUE POSITIVE'{0}'SUSPICIOUS'{1}default{2}} })) {
        $cls    = switch ($f.Verdict) { 'TRUE POSITIVE' {'crit'} 'SUSPICIOUS' {'high'} default {''} }
        $sevCls = switch ($f.Severity) { 'critical' {'crit'} 'high' {'high'} 'medium' {'med'} default {''} }

        $hashHtml = ($f.HashResults | ForEach-Object {
            $hcls = switch ($_.Verdict) { 'MALICIOUS' {'crit'} 'SUSPICIOUS' {'high'} 'CLEAN' {'ok'} default {'unk'} }
            "<span class='hbadge $hcls'>$($_.Hash.Substring(0,[Math]::Min(16,$_.Hash.Length)))... $($_.Verdict) ($($_.Detections)/$($_.Total))</span>"
        }) -join '<br>'

        "<tr class='$cls'>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.Created))</td>
          <td><span class='sev $sevCls'>$([System.Web.HttpUtility]::HtmlEncode($f.Severity))</span></td>
          <td><strong>$([System.Web.HttpUtility]::HtmlEncode($f.AlertName))</strong><br>
              <small style='color:#6c7086'>$([System.Web.HttpUtility]::HtmlEncode($f.Model))</small></td>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.AffectedHosts))</td>
          <td style='font-size:.78em'>$([System.Web.HttpUtility]::HtmlEncode($f.Processes))</td>
          <td style='font-size:.78em'>$hashHtml</td>
          <td><span class='verdict $cls'>$($f.Verdict)</span></td>
        </tr>"
    }

    $tpCount   = ($findings | Where-Object { $_.Verdict -eq 'TRUE POSITIVE' }).Count
    $suspCount = ($findings | Where-Object { $_.Verdict -eq 'SUSPICIOUS'    }).Count
    $revCount  = ($findings | Where-Object { $_.Verdict -eq 'REVIEW'        }).Count

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>V1 Windows Triage</title>
<style>
  body { font-family:'Consolas',monospace; background:#0a0c12; color:#cdd6f4; margin:0; padding:0; }
  .hdr { background:linear-gradient(135deg,#0d1117,#1a0f00); border-bottom:3px solid #ff9800;
         padding:24px 32px; }
  .hdr h1 { margin:0; color:#ff9800; font-size:1.7em; letter-spacing:2px; }
  .hdr .sub { color:#6c7086; font-size:.85em; margin-top:4px; }
  .stat-grid { display:flex; gap:16px; padding:16px 32px; flex-wrap:wrap; }
  .stat { background:#0d1117; border:1px solid #1e2a3a; border-radius:6px; padding:12px 20px;
          min-width:120px; text-align:center; }
  .stat .val { font-size:2em; font-weight:bold; }
  .stat .lbl { font-size:.75em; color:#6c7086; margin-top:4px; }
  .crit .val,.crit { color:#ff5252; } .high .val,.high { color:#ff9800; }
  .med .val,.med   { color:#ffeb3b; } .ok .val,.ok     { color:#69ff47; }
  .unk { color:#6c7086; }
  section { padding:12px 32px 24px; }
  h2 { color:#ff9800; border-bottom:1px solid #1e2a3a; padding-bottom:6px; font-size:1.05em; letter-spacing:1px; }
  table { width:100%; border-collapse:collapse; font-size:.82em; }
  th { background:#0d1117; color:#ff9800; padding:8px 10px; text-align:left;
       border-bottom:2px solid #ff9800; white-space:nowrap; }
  td { padding:7px 10px; border-bottom:1px solid #1e2a3a; vertical-align:top; }
  tr.crit td { background:#1a0505; border-left:3px solid #ff5252; }
  tr.high td { background:#1a0f00; border-left:3px solid #ff9800; }
  tr:hover td { background:#131a28; }
  .sev { border-radius:3px; padding:1px 6px; font-size:.8em; font-weight:bold;
         background:#1e2a3a; }
  .sev.crit { background:#ff5252; color:#fff; }
  .sev.high { background:#ff9800; color:#000; }
  .sev.med  { background:#ffeb3b; color:#000; }
  .verdict  { font-weight:bold; }
  .verdict.crit { color:#ff5252; } .verdict.high { color:#ff9800; }
  .hbadge { display:inline-block; border-radius:3px; padding:1px 5px; margin:1px 0;
            font-size:.75em; font-weight:bold; }
  .hbadge.crit { background:#ff5252; color:#fff; }
  .hbadge.high { background:#ff9800; color:#000; }
  .hbadge.ok   { background:#1a3a1a; color:#69ff47; }
  .hbadge.unk  { background:#1e2a3a; color:#6c7086; }
</style>
</head>
<body>
<div class="hdr">
  <h1>&#x26A0; VISION ONE &mdash; WINDOWS ALERT TRIAGE</h1>
  <div class="sub">Generated: $ts &nbsp;|&nbsp; Lookback: ${AlertLookbackHours}h &nbsp;|&nbsp; Severity filter: $SeverityFilter+</div>
</div>

<div class="stat-grid">
  <div class="stat crit"><div class="val">$tpCount</div><div class="lbl">True Positives</div></div>
  <div class="stat high"><div class="val">$suspCount</div><div class="lbl">Suspicious</div></div>
  <div class="stat"><div class="val">$revCount</div><div class="lbl">Review</div></div>
  <div class="stat"><div class="val">$($findings.Count)</div><div class="lbl">Total Triaged</div></div>
</div>

<section>
  <h2>&#x25B6; TRIAGE RESULTS</h2>
  <table>
    <thead><tr>
      <th>Time</th><th>Severity</th><th>Alert / Model</th>
      <th>Affected Hosts</th><th>Processes</th><th>Hash Enrichment</th><th>Verdict</th>
    </tr></thead>
    <tbody>$($alertRows -join '')</tbody>
  </table>
</section>
</body>
</html>
"@

    $html | Out-File -FilePath $outFile -Encoding UTF8
    Write-Host "[V1-Win] Report saved: $outFile" -ForegroundColor Green
    Write-Host ""
    Write-Host "  TRIAGE SUMMARY:" -ForegroundColor Cyan
    Write-Host "    TRUE POSITIVE : $tpCount" -ForegroundColor Red
    Write-Host "    SUSPICIOUS    : $suspCount" -ForegroundColor Yellow
    Write-Host "    REVIEW        : $revCount" -ForegroundColor Gray
    Write-Host ""

    if ($OpenReport) { Start-Process $outFile }
    return $findings
}

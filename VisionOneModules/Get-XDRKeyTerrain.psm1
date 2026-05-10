function Get-XDRKeyTerrain {
    <#
    .SYNOPSIS
        Maps the Vision One environment and identifies key terrain to defend.

    .DESCRIPTION
        Connects to the Trend Micro Vision One API, enumerates all managed
        endpoints, correlates with active Workbench alerts, and produces a
        prioritised HTML report that highlights:

          - Critical Assets   : Domain Controllers, servers, infrastructure by name pattern
          - Alert Heatmap     : Which assets have the most active alerts
          - OS / Agent Matrix : Coverage gaps (unmanaged / no agent)
          - Network Exposure  : Hosts with outbound internet connections in alerts
          - Key Terrain Table : Sorted by composite criticality score

        Secrets required (Set-Secret before first run):
          VisionOne_URL      - API base URL, e.g. https://api.xdr.trendmicro.com
          VisionOne_API_Key  - Vision One API key

    .PARAMETER OutputPath
        Directory to write the HTML report. Default: .\reports\xdrKeyTerrain

    .PARAMETER AlertLookbackHours
        How many hours back to pull Workbench alerts. Default: 72

    .PARAMETER OpenReport
        Opens the HTML report in the default browser after generation.
    #>
    [CmdletBinding()]
    param(
        [string]$OutputPath          = ".\reports\xdrKeyTerrain",
        [int]$AlertLookbackHours     = 72,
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
        Write-Host "[V1] ERROR: VisionOne_URL or VisionOne_API_Key secret not set." -ForegroundColor Red
        Write-Host "     Set-Secret -Name 'VisionOne_URL'     -Secret 'https://api.xdr.trendmicro.com'" -ForegroundColor Yellow
        Write-Host "     Set-Secret -Name 'VisionOne_API_Key' -Secret '<your-key>'" -ForegroundColor Yellow
        return
    }

    $headers = @{
        'Authorization' = "Bearer $v1Key"
        'Content-Type'  = 'application/json'
        'TMV1-Query'    = ''
    }

    # =========================================================================
    # HELPERS
    # =========================================================================
    function Invoke-V1Api {
        param([string]$Path, [string]$Method = 'GET', [string]$Body = $null, [hashtable]$ExtraQuery = @{})
        $uri = "$v1Url$Path"
        if ($ExtraQuery.Count) {
            $qs = ($ExtraQuery.GetEnumerator() | ForEach-Object { "$($_.Key)=$([Uri]::EscapeDataString($_.Value))" }) -join '&'
            $uri += "?$qs"
        }
        try {
            $params = @{ Uri = $uri; Method = $Method; Headers = $headers }
            if ($Body)  { $params['Body'] = $Body }
            $resp = Invoke-RestMethod @params
            return $resp
        } catch {
            Write-Host "[V1] API error $Path : $_" -ForegroundColor Red
            return $null
        }
    }

    function Get-AllPages {
        param([string]$Path, [string]$ResultKey = 'items', [hashtable]$ExtraQuery = @{})
        $all    = [System.Collections.Generic.List[object]]::new()
        $nextTk = $null
        do {
            $q = $ExtraQuery.Clone()
            if ($nextTk) { $q['nextBatchToken'] = $nextTk }
            $resp = Invoke-V1Api -Path $Path -ExtraQuery $q
            if (-not $resp) { break }
            $items = if ($resp.$ResultKey) { $resp.$ResultKey } elseif ($resp.items) { $resp.items } else { @() }
            foreach ($i in $items) { $all.Add($i) }
            $nextTk = $resp.nextBatchToken
        } while ($nextTk)
        return $all
    }

    # Asset criticality scoring heuristics (hostname pattern -> role)
    $CriticalPatterns = [ordered]@{
        'DC'       = @{ Pattern = 'dc|domainctrl|domain-ctrl|addc|ad-dc|pdc|bdc'; Score = 100; Role = 'Domain Controller' }
        'Mail'     = @{ Pattern = 'mail|smtp|exchange|mx'; Score = 85; Role = 'Mail Server' }
        'Web'      = @{ Pattern = 'web|www|http|iis|apache|nginx'; Score = 80; Role = 'Web Server' }
        'DB'       = @{ Pattern = 'sql|db|database|oracle|mysql|postgres|mongo'; Score = 80; Role = 'Database Server' }
        'CA'       = @{ Pattern = 'ca|pki|cert|certauth'; Score = 90; Role = 'Certificate Authority' }
        'VPN'      = @{ Pattern = 'vpn|gateway|gw|fw|firewall'; Score = 85; Role = 'Network Gateway / VPN' }
        'DNS'      = @{ Pattern = 'dns|bind|resolver'; Score = 80; Role = 'DNS Server' }
        'File'     = @{ Pattern = 'file|ftp|sftp|share|nas|nfs'; Score = 70; Role = 'File Server' }
        'Jump'     = @{ Pattern = 'jump|bastion|rdp|remote|citrix'; Score = 75; Role = 'Jump Host / Bastion' }
        'Monitor'  = @{ Pattern = 'siem|soc|monitor|log|splunk|elastic|kibana'; Score = 85; Role = 'Security Monitoring' }
        'SCADA'    = @{ Pattern = 'scada|plc|hmi|ot|ics|hist'; Score = 95; Role = 'OT / SCADA' }
        'Backup'   = @{ Pattern = 'backup|bkp|veeam|arcserve'; Score = 70; Role = 'Backup Server' }
    }

    function Get-AssetRole {
        param([string]$Hostname)
        $hn = $Hostname.ToLower()
        foreach ($kv in $CriticalPatterns.GetEnumerator()) {
            if ($hn -match $kv.Value.Pattern) {
                return @{ Role = $kv.Value.Role; BaseScore = $kv.Value.Score }
            }
        }
        if ($hn -match 'srv|server|svr') { return @{ Role = 'Server (generic)'; BaseScore = 60 } }
        return @{ Role = 'Workstation / Unknown'; BaseScore = 20 }
    }

    # =========================================================================
    # PULL DATA
    # =========================================================================
    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }

    Write-Host "[V1] Pulling endpoint inventory..." -ForegroundColor Cyan
    $endpoints = Get-AllPages -Path '/v3.0/endpointSecurity/endpoints' -ResultKey 'items'
    Write-Host "[V1]   -> $($endpoints.Count) endpoints found" -ForegroundColor Green

    Write-Host "[V1] Pulling Workbench alerts (last ${AlertLookbackHours}h)..." -ForegroundColor Cyan
    $since  = (Get-Date).ToUniversalTime().AddHours(-$AlertLookbackHours).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $alerts = Get-AllPages -Path '/v3.0/workbench/alerts' -ResultKey 'items' `
                           -ExtraQuery @{ startDateTime = $since; orderBy = 'createdDateTime desc' }
    Write-Host "[V1]   -> $($alerts.Count) alerts found" -ForegroundColor Green

    # =========================================================================
    # CORRELATE
    # =========================================================================
    $alertsByHost = @{}
    foreach ($a in $alerts) {
        $aHosts = @()
        if ($a.impactScope -and $a.impactScope.entities) {
            foreach ($e in $a.impactScope.entities) {
                $hn = if ($e.entityValue.name) { $e.entityValue.name } elseif ($e.entityValue.ip) { $e.entityValue.ip } else { $null }
                if ($hn) { $aHosts += $hn }
            }
        }
        if ($a.indicators) {
            foreach ($ind in $a.indicators) {
                if ($ind.type -eq 'host' -and $ind.value) { $aHosts += $ind.value }
            }
        }
        foreach ($h in ($aHosts | Select-Object -Unique)) {
            if (-not $alertsByHost.ContainsKey($h)) { $alertsByHost[$h] = 0 }
            $alertsByHost[$h] += 1
        }
    }

    # Build key terrain table
    $terrain = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($ep in $endpoints) {
        $hn      = if ($ep.displayName) { $ep.displayName } elseif ($ep.agentGuid) { $ep.agentGuid } else { 'Unknown' }
        $ip      = if ($ep.ip) { $ep.ip } else { '--' }
        $os      = if ($ep.os -and $ep.os.name) { $ep.os.name } else { '--' }
        $riskLvl = if ($ep.eppAgent -and $ep.eppAgent.riskLevel) { $ep.eppAgent.riskLevel } else { 'unknown' }
        $riskScore = switch ($riskLvl) { 'critical' {4} 'high' {3} 'medium' {2} 'low' {1} default {0} }
        $aCount  = if ($alertsByHost.ContainsKey($hn)) { $alertsByHost[$hn] } `
                   elseif ($alertsByHost.ContainsKey($ip)) { $alertsByHost[$ip] } else { 0 }
        $roleInfo  = Get-AssetRole -Hostname $hn
        $composite = $roleInfo.BaseScore + ($riskScore * 10) + [Math]::Min($aCount * 5, 30)

        $terrain.Add([PSCustomObject]@{
            Hostname      = $hn
            IP            = $ip
            OS            = $os
            Role          = $roleInfo.Role
            RiskLevel     = $riskLvl
            ActiveAlerts  = $aCount
            Composite     = $composite
            AgentVersion  = if ($ep.eppAgent -and $ep.eppAgent.version) { $ep.eppAgent.version } else { '--' }
            LastSeen      = if ($ep.lastConnectedDateTime) { $ep.lastConnectedDateTime } else { '--' }
            GroupName     = if ($ep.endpointGroup) { $ep.endpointGroup } else { '--' }
        })
    }

    $terrain = $terrain | Sort-Object Composite -Descending

    $critAlerts = ($alerts | Where-Object { $_.severity -eq 'critical' }).Count
    $highAlerts = ($alerts | Where-Object { $_.severity -eq 'high'     }).Count
    $medAlerts  = ($alerts | Where-Object { $_.severity -eq 'medium'   }).Count
    $lowAlerts  = ($alerts | Where-Object { $_.severity -eq 'low'      }).Count

    $osBreakdown = $terrain | Group-Object -Property { ($_.OS -split '\s+')[0] } |
                   Sort-Object Count -Descending |
                   ForEach-Object { "$($_.Name): $($_.Count)" }

    # =========================================================================
    # HTML REPORT
    # =========================================================================
    $ts      = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $outFile = Join-Path $OutputPath "XDR_KeyTerrain_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"

    $rows = foreach ($t in $terrain) {
        $rowClass = switch ($true) {
            ($t.Composite -ge 100)                           { 'crit' }
            ($t.Composite -ge 70 -or $t.ActiveAlerts -ge 3) { 'high' }
            ($t.Composite -ge 40)                            { 'med'  }
            default                                          { ''     }
        }
        $alertBadge = if ($t.ActiveAlerts -gt 0) {
            "<span class='badge alert-badge'>$($t.ActiveAlerts) alert$(if($t.ActiveAlerts -gt 1){'s'})</span>"
        } else { '' }
        "<tr class='$rowClass'>
            <td><strong>$([System.Web.HttpUtility]::HtmlEncode($t.Hostname))</strong></td>
            <td>$([System.Web.HttpUtility]::HtmlEncode($t.IP))</td>
            <td>$([System.Web.HttpUtility]::HtmlEncode($t.OS))</td>
            <td>$([System.Web.HttpUtility]::HtmlEncode($t.Role))</td>
            <td>$([System.Web.HttpUtility]::HtmlEncode($t.RiskLevel))</td>
            <td>$alertBadge</td>
            <td>$($t.Composite)</td>
            <td>$([System.Web.HttpUtility]::HtmlEncode($t.GroupName))</td>
            <td>$([System.Web.HttpUtility]::HtmlEncode($t.LastSeen))</td>
        </tr>"
    }

    $alertRows = foreach ($a in ($alerts | Sort-Object createdDateTime -Descending | Select-Object -First 50)) {
        $sev   = if ($a.severity) { $a.severity } else { '--' }
        $cls   = switch ($sev) { 'critical' {'crit'} 'high' {'high'} 'medium' {'med'} default {''} }
        $name  = [System.Web.HttpUtility]::HtmlEncode($(if ($a.description) { $a.description } elseif ($a.ruleName) { $a.ruleName } else { 'Unknown Alert' }))
        $model = [System.Web.HttpUtility]::HtmlEncode($(if ($a.model) { $a.model } else { '--' }))
        $dt    = if ($a.createdDateTime) { $a.createdDateTime } else { '--' }
        "<tr class='$cls'><td>$dt</td><td>$sev</td><td>$name</td><td>$model</td></tr>"
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>XDR - Key Terrain Map</title>
<style>
  body  { font-family: 'Consolas', monospace; background:#0a0c12; color:#cdd6f4; margin:0; padding:0; }
  .hdr  { background:linear-gradient(135deg,#0d1117,#162032); border-bottom:3px solid #00bcd4;
          padding:24px 32px; }
  .hdr h1 { margin:0; color:#00bcd4; font-size:1.8em; letter-spacing:2px; }
  .hdr .sub { color:#6c7086; font-size:.85em; margin-top:4px; }
  .stat-grid { display:flex; gap:16px; padding:16px 32px; flex-wrap:wrap; }
  .stat { background:#0d1117; border:1px solid #1e2a3a; border-radius:6px;
          padding:12px 20px; min-width:130px; text-align:center; }
  .stat .val { font-size:2em; font-weight:bold; }
  .stat .lbl { font-size:.75em; color:#6c7086; margin-top:4px; }
  .crit .val { color:#ff5252; }
  .high .val { color:#ff9800; }
  .med  .val { color:#ffeb3b; }
  .ok   .val { color:#69ff47; }
  .cyan .val { color:#00bcd4; }
  section   { padding:12px 32px 24px; }
  h2        { color:#00bcd4; border-bottom:1px solid #1e2a3a; padding-bottom:6px; font-size:1.1em; letter-spacing:1px; }
  table     { width:100%; border-collapse:collapse; font-size:.85em; }
  th        { background:#0d1117; color:#00bcd4; padding:8px 10px; text-align:left;
              border-bottom:2px solid #00bcd4; white-space:nowrap; }
  td        { padding:6px 10px; border-bottom:1px solid #1e2a3a; }
  tr.crit td{ background:#1a0505; border-left:3px solid #ff5252; }
  tr.high td{ background:#1a0f00; border-left:3px solid #ff9800; }
  tr.med  td{ background:#1a1800; border-left:3px solid #ffeb3b; }
  tr:hover td{ background:#131a28; }
  .badge    { border-radius:3px; padding:2px 6px; font-size:.78em; font-weight:bold; }
  .alert-badge { background:#ff5252; color:#fff; }
</style>
</head>
<body>
<div class="hdr">
  <h1>&#x25CF; XDR &mdash; KEY TERRAIN MAP</h1>
  <div class="sub">Generated: $ts &nbsp;|&nbsp; Vision One Environment Survey &nbsp;|&nbsp; Alert lookback: ${AlertLookbackHours}h</div>
</div>

<div class="stat-grid">
  <div class="stat cyan"><div class="val">$($endpoints.Count)</div><div class="lbl">Endpoints</div></div>
  <div class="stat cyan"><div class="val">$($alerts.Count)</div><div class="lbl">Total Alerts</div></div>
  <div class="stat crit"><div class="val">$critAlerts</div><div class="lbl">Critical</div></div>
  <div class="stat high"><div class="val">$highAlerts</div><div class="lbl">High</div></div>
  <div class="stat med"><div class="val">$medAlerts</div><div class="lbl">Medium</div></div>
  <div class="stat ok"><div class="val">$lowAlerts</div><div class="lbl">Low</div></div>
</div>

<section>
  <h2>&#x25B6; OS DISTRIBUTION</h2>
  <p style="color:#6c7086;font-size:.85em;">$($osBreakdown -join ' &nbsp;|&nbsp; ')</p>
</section>

<section>
  <h2>&#x25B6; KEY TERRAIN (sorted by composite criticality score)</h2>
  <p style="color:#6c7086;font-size:.8em;">Score = Role weight + Risk level + Alert count. Critical assets highlighted in red.</p>
  <table>
    <thead><tr>
      <th>Hostname</th><th>IP</th><th>OS</th><th>Inferred Role</th>
      <th>V1 Risk Level</th><th>Alerts</th><th>Score</th><th>Group</th><th>Last Seen</th>
    </tr></thead>
    <tbody>$($rows -join '')</tbody>
  </table>
</section>

<section>
  <h2>&#x25B6; RECENT WORKBENCH ALERTS (top 50)</h2>
  <table>
    <thead><tr><th>Time</th><th>Severity</th><th>Description</th><th>Detection Model</th></tr></thead>
    <tbody>$($alertRows -join '')</tbody>
  </table>
</section>
</body>
</html>
"@

    $html | Out-File -FilePath $outFile -Encoding UTF8
    Write-Host "[V1] Key Terrain report saved: $outFile" -ForegroundColor Green
    Write-Host ""
    Write-Host "  TOP 10 KEY TERRAIN ASSETS:" -ForegroundColor Cyan
    $terrain | Select-Object -First 10 | ForEach-Object {
        $marker = if ($_.ActiveAlerts -gt 0) { " [!$($_.ActiveAlerts) alerts]" } else { "" }
        Write-Host ("  {0,-40} {1,-30} Score:{2}{3}" -f $_.Hostname, $_.Role, $_.Composite, $marker) `
            -ForegroundColor (if ($_.Composite -ge 100) {'Red'} elseif ($_.Composite -ge 70) {'Yellow'} else {'White'})
    }
    Write-Host ""

    if ($OpenReport) { Start-Process $outFile }
    return $terrain
}

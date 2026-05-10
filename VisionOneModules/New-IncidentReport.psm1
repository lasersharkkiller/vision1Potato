function New-IncidentReport {
    <#
    .SYNOPSIS
        Interactive incident report generator.

    .DESCRIPTION
        Guides the analyst through filing a structured incident report
        (time, affected assets, TTP, IOCs, actions taken, status,
        recommendations). Auto-populates context from recent triage
        reports if they exist.

        Outputs both HTML (for review) and plain text (for copy-paste
        into a ticketing / reporting portal).

    .PARAMETER ReportsPath
        Directory containing previous triage HTML reports for auto-context.
        Default: .\reports

    .PARAMETER OutputPath
        Where to save generated incident reports. Default: .\reports\incidents

    .PARAMETER OpenReport
        Opens the HTML report after generation.

    .PARAMETER IncidentTitle
        Pre-fill the incident title (skips that prompt).
    #>
    [CmdletBinding()]
    param(
        [string]$ReportsPath   = '.\reports',
        [string]$OutputPath    = '.\reports\incidents',
        [switch]$OpenReport,
        [string]$IncidentTitle = ''
    )

    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }

    # =========================================================================
    # AUTO-CONTEXT from recent triage reports
    # =========================================================================
    $autoHosts = [System.Collections.Generic.List[string]]::new()
    $autoIOCs  = [System.Collections.Generic.List[string]]::new()
    $autoTTPs  = [System.Collections.Generic.List[string]]::new()

    if (Test-Path $ReportsPath) {
        $recentReports = Get-ChildItem -Path $ReportsPath -Filter '*.html' -Recurse -ErrorAction SilentlyContinue |
                         Sort-Object LastWriteTime -Descending | Select-Object -First 5
        foreach ($rpt in $recentReports) {
            $content = Get-Content $rpt.FullName -Raw -ErrorAction SilentlyContinue
            if (-not $content) { continue }
            # Extract hostnames (simple pattern matching from triage report content)
            $hostMatches = [regex]::Matches($content, '(?:dc|srv|web|mail|dns|vpn|ca|db|hmi|jump)\w{0,20}', 'IgnoreCase')
            foreach ($m in $hostMatches) { if ($m.Value.Length -gt 3) { $autoHosts.Add($m.Value) } }
            # Extract IPs
            $ipMatches = [regex]::Matches($content, '\b(?:\d{1,3}\.){3}\d{1,3}\b')
            foreach ($m in $ipMatches) { $autoIOCs.Add($m.Value) }
            # Extract MITRE tags
            $mitreMatches = [regex]::Matches($content, 'T\d{4}(?:\.\d{3})?')
            foreach ($m in $mitreMatches) { $autoTTPs.Add($m.Value) }
        }
        $autoHosts = [System.Collections.Generic.List[string]]($autoHosts | Select-Object -Unique | Select-Object -First 10)
        $autoIOCs  = [System.Collections.Generic.List[string]]($autoIOCs  | Select-Object -Unique | Select-Object -First 10)
        $autoTTPs  = [System.Collections.Generic.List[string]]($autoTTPs  | Select-Object -Unique | Select-Object -First 10)
    }

    # =========================================================================
    # INTERACTIVE PROMPTS
    # =========================================================================
    $now = Get-Date
    Write-Host ""
    Write-Host "  INCIDENT REPORT BUILDER" -ForegroundColor Cyan
    Write-Host ("  " + "="*50) -ForegroundColor DarkCyan
    Write-Host ""

    # Title
    if (-not $IncidentTitle) {
        $IncidentTitle = (Read-Host "  Incident Title (e.g. 'Kerberoasting on DC01')").Trim()
    }
    if (-not $IncidentTitle) { $IncidentTitle = 'Untitled Incident' }

    # Detection time
    $detectedStr = (Read-Host "  Detection Time [$($now.ToString('yyyy-MM-dd HH:mm'))]").Trim()
    $detectedTime = if ($detectedStr) { $detectedStr } else { $now.ToString('yyyy-MM-dd HH:mm') }

    # Incident start (when did the attack start, if known)
    $startStr = (Read-Host "  Estimated Attack Start (blank = unknown)").Trim()
    $attackStart = if ($startStr) { $startStr } else { 'Unknown' }

    # Affected systems
    $suggestedHosts = if ($autoHosts.Count -gt 0) { " [Suggested: $($autoHosts -join ', ')]" } else { '' }
    $hostsInput = (Read-Host "  Affected Systems$suggestedHosts").Trim()
    $affectedHosts = if ($hostsInput) { $hostsInput } elseif ($autoHosts.Count -gt 0) { $autoHosts -join ', ' } else { 'Unknown' }

    # Severity
    Write-Host "  Severity: 1=Critical, 2=High, 3=Medium, 4=Low" -ForegroundColor Gray
    $sevChoice = (Read-Host "  Severity [1-4, default 2]").Trim()
    $severity = switch ($sevChoice) { '1' {'CRITICAL'} '3' {'MEDIUM'} '4' {'LOW'} default {'HIGH'} }

    # TTPs observed
    $suggestedTTPs = if ($autoTTPs.Count -gt 0) { " [Auto-detected: $($autoTTPs -join ', ')]" } else { '' }
    $ttpInput = (Read-Host "  TTPs Observed (MITRE IDs)$suggestedTTPs").Trim()
    $ttps = if ($ttpInput) { $ttpInput } elseif ($autoTTPs.Count -gt 0) { $autoTTPs -join ', ' } else { 'Unknown' }

    # IOCs
    $suggestedIOCs = if ($autoIOCs.Count -gt 0) { " [Auto-detected: $($autoIOCs -join ', ')]" } else { '' }
    $iocInput = (Read-Host "  IOCs (IPs, hashes, domains)$suggestedIOCs").Trim()
    $iocs = if ($iocInput) { $iocInput } elseif ($autoIOCs.Count -gt 0) { $autoIOCs -join ', ' } else { 'None identified' }

    # Attack summary
    Write-Host "  Describe the attack (1-2 sentences):" -ForegroundColor Gray
    $summary = (Read-Host "  Summary").Trim()
    if (-not $summary) { $summary = 'Attack details under investigation.' }

    # Actions taken
    Write-Host "  Actions taken so far (comma-separated):" -ForegroundColor Gray
    Write-Host "    e.g. Host isolated, IOC blocked in V1, Password reset, Ticket invalidated" -ForegroundColor DarkGray
    $actionsInput = (Read-Host "  Actions").Trim()
    $actions = if ($actionsInput) { $actionsInput -split ',' | ForEach-Object { $_.Trim() } } else { @('Under investigation') }

    # Current status
    Write-Host "  Current Status: 1=Contained, 2=Active/Ongoing, 3=Eradicated, 4=Monitoring" -ForegroundColor Gray
    $statChoice = (Read-Host "  Status [1-4, default 2]").Trim()
    $status = switch ($statChoice) { '1' {'CONTAINED'} '3' {'ERADICATED'} '4' {'MONITORING'} default {'ACTIVE / ONGOING'} }

    # Recommendations
    Write-Host "  Next recommended actions (comma-separated):" -ForegroundColor Gray
    $recoInput = (Read-Host "  Recommendations").Trim()
    $recommendations = if ($recoInput) { $recoInput -split ',' | ForEach-Object { $_.Trim() } } `
                       else { @('Continue monitoring', 'Review affected systems for additional indicators') }

    # Analyst name
    $analyst = (Read-Host "  Analyst Name/Team").Trim()
    if (-not $analyst) { $analyst = $env:USERNAME }

    # =========================================================================
    # GENERATE PLAIN TEXT (for LS portal copy-paste)
    # =========================================================================
    $incidentId = "INC-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    $separator = "=" * 60

    $plainText = @"
$separator
INCIDENT REPORT
$separator
Report ID    : $incidentId
Title        : $IncidentTitle
Analyst      : $analyst
Reported     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') UTC
$separator

DETECTION TIME  : $detectedTime
ATTACK START    : $attackStart
SEVERITY        : $severity
STATUS          : $status

AFFECTED SYSTEMS:
  $affectedHosts

ATTACK SUMMARY:
  $summary

TTPs (MITRE ATT&CK):
  $ttps

INDICATORS OF COMPROMISE:
  $iocs

ACTIONS TAKEN:
$(($actions | ForEach-Object { "  - $_" }) -join "`n")

RECOMMENDATIONS:
$(($recommendations | ForEach-Object { "  - $_" }) -join "`n")

$separator
END OF REPORT - $incidentId
$separator
"@

    # =========================================================================
    # GENERATE HTML
    # =========================================================================
    $sevColor = switch ($severity) { 'CRITICAL' {'#ff5252'} 'HIGH' {'#ff9800'} 'MEDIUM' {'#ffeb3b'} default {'#69ff47'} }
    $statColor = switch ($status) { 'CONTAINED' {'#69ff47'} 'ERADICATED' {'#69ff47'} 'MONITORING' {'#ffeb3b'} default {'#ff5252'} }

    $actionRows  = ($actions       | ForEach-Object { "<li>$([System.Web.HttpUtility]::HtmlEncode($_))</li>" }) -join ''
    $recoRows    = ($recommendations | ForEach-Object { "<li>$([System.Web.HttpUtility]::HtmlEncode($_))</li>" }) -join ''

    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

    $html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>$incidentId - Incident Report</title>
<style>
  body { font-family:'Consolas',monospace; background:#0a0c12; color:#cdd6f4; margin:0; padding:0; }
  .hdr { background:linear-gradient(135deg,#0d1117,#1a1200); border-bottom:3px solid $sevColor; padding:24px 32px; }
  .hdr h1 { margin:0; color:$sevColor; font-size:1.6em; letter-spacing:2px; }
  .hdr .sub { color:#6c7086; font-size:.85em; margin-top:4px; }
  .body { padding:20px 32px; }
  .badge { display:inline-block; border-radius:4px; padding:4px 12px; font-weight:bold; font-size:.9em; }
  .field { margin:14px 0; }
  .field .lbl { color:#6c7086; font-size:.8em; text-transform:uppercase; letter-spacing:1px; margin-bottom:4px; }
  .field .val { color:#cdd6f4; font-size:1em; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; margin:16px 0; }
  .card { background:#0d1117; border:1px solid #1e2a3a; border-radius:6px; padding:16px; }
  .card h3 { color:#00bcd4; margin:0 0 10px; font-size:.9em; letter-spacing:1px; }
  ul { margin:6px 0; padding-left:18px; }
  li { margin:3px 0; font-size:.9em; }
  .plaintext { background:#04060a; border:1px solid #1e2a3a; border-radius:4px; padding:16px;
               font-family:monospace; font-size:.8em; color:#a6adc8; white-space:pre-wrap;
               margin-top:16px; }
  .copy-btn { background:#00bcd4; color:#000; border:none; border-radius:4px; padding:6px 14px;
              cursor:pointer; font-family:monospace; font-size:.8em; margin-bottom:6px; }
</style></head><body>
<div class="hdr">
  <h1>&#x26A0; $([System.Web.HttpUtility]::HtmlEncode($IncidentTitle))</h1>
  <div class="sub">$incidentId &nbsp;|&nbsp; Analyst: $([System.Web.HttpUtility]::HtmlEncode($analyst)) &nbsp;|&nbsp; Generated: $ts</div>
</div>
<div class="body">
  <div style="margin-bottom:16px">
    <span class="badge" style="background:$sevColor;color:#000;margin-right:8px">$severity</span>
    <span class="badge" style="background:$statColor;color:#000">$status</span>
  </div>
  <div class="grid">
    <div class="card">
      <h3>TIMELINE</h3>
      <div class="field"><div class="lbl">Detection Time</div><div class="val">$([System.Web.HttpUtility]::HtmlEncode($detectedTime))</div></div>
      <div class="field"><div class="lbl">Attack Start</div><div class="val">$([System.Web.HttpUtility]::HtmlEncode($attackStart))</div></div>
      <div class="field"><div class="lbl">Report Filed</div><div class="val">$ts</div></div>
    </div>
    <div class="card">
      <h3>AFFECTED SYSTEMS</h3>
      <div class="val">$([System.Web.HttpUtility]::HtmlEncode($affectedHosts))</div>
    </div>
    <div class="card">
      <h3>ATTACK SUMMARY</h3>
      <div class="val">$([System.Web.HttpUtility]::HtmlEncode($summary))</div>
      <div class="field" style="margin-top:10px"><div class="lbl">TTPs (MITRE)</div><div class="val" style="color:#ff9800">$([System.Web.HttpUtility]::HtmlEncode($ttps))</div></div>
    </div>
    <div class="card">
      <h3>INDICATORS OF COMPROMISE</h3>
      <div class="val" style="word-break:break-all">$([System.Web.HttpUtility]::HtmlEncode($iocs))</div>
    </div>
    <div class="card">
      <h3>ACTIONS TAKEN</h3>
      <ul>$actionRows</ul>
    </div>
    <div class="card">
      <h3>RECOMMENDATIONS</h3>
      <ul>$recoRows</ul>
    </div>
  </div>
  <h3 style="color:#00bcd4;margin-top:24px">PLAIN TEXT (copy for LS portal)</h3>
  <button class="copy-btn" onclick="navigator.clipboard.writeText(document.getElementById('pt').innerText)">Copy to Clipboard</button>
  <div class="plaintext" id="pt">$([System.Web.HttpUtility]::HtmlEncode($plainText))</div>
</div>
</body></html>
"@

    # =========================================================================
    # SAVE
    # =========================================================================
    $outFile  = Join-Path $OutputPath "$incidentId.html"
    $txtFile  = Join-Path $OutputPath "$incidentId.txt"
    $html     | Out-File -FilePath $outFile -Encoding UTF8
    $plainText | Out-File -FilePath $txtFile -Encoding UTF8

    Write-Host ""
    Write-Host "  Report ID : $incidentId" -ForegroundColor Cyan
    Write-Host "  HTML      : $outFile" -ForegroundColor Green
    Write-Host "  Text      : $txtFile" -ForegroundColor Green
    Write-Host ""
    Write-Host "  Copy-paste the plain text file into the LS reporting portal." -ForegroundColor Gray
    Write-Host ""

    if ($OpenReport) { Start-Process $outFile }
    return [PSCustomObject]@{
        IncidentId     = $incidentId
        Title          = $IncidentTitle
        Severity       = $severity
        Status         = $status
        AffectedHosts  = $affectedHosts
        TTPs           = $ttps
        IOCs           = $iocs
        Actions        = $actions
        Analyst        = $analyst
        HtmlFile       = $outFile
        TextFile       = $txtFile
    }
}

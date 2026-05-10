function Invoke-ADAttackDetector {
    <#
    .SYNOPSIS
        Detect Active Directory attacks via Vision One XDR + Windows Event Logs.

    .DESCRIPTION
        Correlates Vision One OAT detections and Workbench alerts for AD-specific
        MITRE techniques (Kerberoasting, DCSync, Golden Ticket, GPO abuse, etc.),
        and optionally queries Windows Event Logs directly on a Domain Controller.

        Event IDs checked on DC:
          4768/4769 RC4 encryption  - Kerberoasting / AS-REP roasting
          4662 replication GUIDs    - DCSync (DS-Replication-Get-Changes)
          4720                      - New user account created
          4728/4732/4756            - User added to privileged group
          4698                      - Scheduled task created
          7045                      - New service installed
          5136                      - AD object modified (GPO changes)
          4625/4771                 - Failed logons / Kerberos pre-auth failures
          4648                      - Explicit credential use (Pass-the-Hash)

        Secrets required:
          VisionOne_URL      - e.g. https://api.xdr.trendmicro.com
          VisionOne_API_Key  - Vision One API key

    .PARAMETER AlertLookbackHours
        How far back to pull V1 data. Default: 24

    .PARAMETER DCHostname
        Hostname of a Domain Controller to query event logs from.
        Requires PowerShell remoting or local execution on the DC.

    .PARAMETER EventLookbackHours
        How many hours of event logs to check. Default: 24

    .PARAMETER OutputPath
        Directory for HTML report. Default: .\reports\adDetection

    .PARAMETER OpenReport
        Opens the HTML report after generation.
    #>
    [CmdletBinding()]
    param(
        [int]$AlertLookbackHours  = 24,
        [string]$DCHostname       = '',
        [int]$EventLookbackHours  = 24,
        [string]$OutputPath       = '.\reports\adDetection',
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
        Write-Host "[AD-Det] ERROR: VisionOne_URL or VisionOne_API_Key secret not set." -ForegroundColor Red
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
        } catch { Write-Host "[AD-Det] API $Path : $_" -ForegroundColor Red; return $null }
    }

    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }

    $findings   = [System.Collections.Generic.List[PSCustomObject]]::new()
    $adScore    = 0

    # AD-relevant MITRE techniques
    $adMitre = @(
        'T1558','T1558.001','T1558.002','T1558.003','T1558.004',  # Kerberos ticket attacks
        'T1003.006',                                               # DCSync
        'T1484','T1484.001','T1484.002',                          # Domain/GPO policy modification
        'T1136','T1136.001','T1136.002',                          # Create account
        'T1098','T1098.001',                                       # Account manipulation
        'T1207',                                                   # Rogue DC
        'T1649',                                                   # Steal/Forge certs
        'T1550.002',                                               # Pass-the-Hash
        'T1550.003',                                               # Pass-the-Ticket
        'T1187',                                                   # Forced Auth
        'T1171',                                                   # LLMNR/NBT-NS Poisoning
        'T1110',                                                   # Brute force
        'T1078.002'                                                # Domain accounts
    )

    # Score weights by technique severity
    $adScoreWeights = @{
        'T1003.006' = 50   # DCSync = critical
        'T1558.001' = 40   # Golden Ticket
        'T1558.002' = 35   # Silver Ticket
        'T1558.003' = 30   # Kerberoasting
        'T1558.004' = 30   # AS-REP roasting
        'T1484'     = 35   # GPO modification
        'T1649'     = 40   # Cert abuse
        'T1207'     = 50   # Rogue DC
        'T1550.002' = 25   # PtH
        'T1550.003' = 25   # PtT
    }

    # =========================================================================
    # MODULE 1: VISION ONE OAT
    # =========================================================================
    Write-Host "[AD-Det] Pulling Vision One OAT detections..." -ForegroundColor Cyan
    $since = (Get-Date).ToUniversalTime().AddHours(-$AlertLookbackHours).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $oatResp  = Invoke-V1Api -Path '/v3.0/xdr/oat/detections' -Query @{ startDateTime = $since }
    $oatItems = if ($oatResp -and $oatResp.items) { $oatResp.items } else { @() }

    foreach ($oat in $oatItems) {
        $tech = if ($oat.mitreTechnique) { $oat.mitreTechnique } else { '' }
        $isAD = $false
        foreach ($m in $adMitre) { if ($tech -like "$m*") { $isAD = $true; break } }
        # Also check by name patterns
        $cmdLine = if ($oat.detail -and $oat.detail.commandLine) { $oat.detail.commandLine } else { '' }
        $adKeywords = @('kerberoast','dcsync','mimikatz','rubeus','impacket','secretsdump',
                        'invoke-kerberoast','get-domainspnticket','get-spnticket',
                        'lsadump','dcshadow','skeleton key','golden ticket','silver ticket',
                        'pass-the-hash','overpass-the-hash','pass-the-ticket')
        foreach ($kw in $adKeywords) {
            if ($cmdLine -match $kw) { $isAD = $true; break }
        }

        if ($isAD) {
            $weight = 0
            foreach ($k in $adScoreWeights.Keys) { if ($tech -like "$k*") { $weight = $adScoreWeights[$k]; break } }
            if ($weight -eq 0) { $weight = 20 }
            $adScore += $weight

            $host_ = if ($oat.endpoint -and $oat.endpoint.hostName) { $oat.endpoint.hostName } else { '--' }
            $time_ = if ($oat.detectedDateTime) { $oat.detectedDateTime } else { '--' }
            $findings.Add([PSCustomObject]@{
                Source   = 'V1 OAT'
                Severity = 'critical'
                TTP      = $tech
                Finding  = "OAT: $(if ($oat.name) { $oat.name } else { $tech }) | Cmd: $($cmdLine.Substring(0,[Math]::Min(120,$cmdLine.Length)))"
                Host     = $host_
                Time     = $time_
            })
        }
    }
    Write-Host "[AD-Det]   -> $($oatItems.Count) OAT detections, $($findings.Count) AD-related" -ForegroundColor Green

    # =========================================================================
    # MODULE 2: VISION ONE WORKBENCH ALERTS
    # =========================================================================
    Write-Host "[AD-Det] Pulling Vision One Workbench alerts..." -ForegroundColor Cyan
    $wbResp  = Invoke-V1Api -Path '/v3.0/workbench/alerts' -Query @{ startDateTime = $since }
    $wbItems = if ($wbResp -and $wbResp.items) { $wbResp.items } else { @() }

    $adAlertKeywords = @('kerberos','kerberoast','dcsync','golden','silver','ticket','lsass',
                          'mimikatz','rubeus','credential dump','pass.the.hash','gpo','group policy',
                          'domain controller','active directory','ldap','replication','dcshadow',
                          'certificate','enrollment','esc1','esc8','adcs','pass.the.ticket')
    $wbADCount = 0
    foreach ($a in $wbItems) {
        $desc = if ($a.description) { $a.description.ToLower() } else { '' }
        $rule = if ($a.ruleName)    { $a.ruleName.ToLower() }    else { '' }
        $combined = "$desc $rule"
        $isAD = $false
        foreach ($kw in $adAlertKeywords) { if ($combined -match $kw) { $isAD = $true; break } }
        if ($isAD) {
            $wbADCount++
            $adScore += 20
            $sev  = if ($a.severity) { $a.severity } else { 'unknown' }
            $time = if ($a.createdDateTime) { $a.createdDateTime } else { '--' }
            $hosts = ($a.impactScope.entities | ForEach-Object {
                if ($_.entityValue.name) { $_.entityValue.name }
            } | Select-Object -Unique) -join ', '
            $findings.Add([PSCustomObject]@{
                Source   = 'V1 Alert'
                Severity = $sev
                TTP      = if ($a.model) { $a.model } else { '--' }
                Finding  = if ($a.description) { $a.description } elseif ($a.ruleName) { $a.ruleName } else { 'Unknown' }
                Host     = $hosts
                Time     = $time
            })
        }
    }
    Write-Host "[AD-Det]   -> $($wbItems.Count) alerts, $wbADCount AD-related" -ForegroundColor Green

    # =========================================================================
    # MODULE 3: WINDOWS EVENT LOGS (if DC provided)
    # =========================================================================
    $eventFindings = [System.Collections.Generic.List[PSCustomObject]]::new()
    if ($DCHostname) {
        Write-Host "[AD-Det] Querying event logs on DC: $DCHostname..." -ForegroundColor Cyan
        $evtSince = (Get-Date).AddHours(-$EventLookbackHours)

        $eventChecks = @(
            @{ Log='Security'; Id=4769; Filter={ $_.Properties[5].Value -eq '0x17' }
               Label='Kerberoasting (TGS-REQ RC4)'; Severity='critical'; Score=30 },
            @{ Log='Security'; Id=4768; Filter={ $_.Properties[6].Value -eq '0x17' }
               Label='AS-REP Roasting (TGT RC4)'; Severity='critical'; Score=30 },
            @{ Log='Security'; Id=4662
               Filter={ $_.Properties[8].Value -match '1131f6aa|1131f6ad|1131f6ad|89e95b76' }
               Label='DCSync (Replication Rights Abused)'; Severity='critical'; Score=50 },
            @{ Log='Security'; Id=4720; Filter={ $true }
               Label='New User Account Created'; Severity='high'; Score=15 },
            @{ Log='Security'; Id=4728; Filter={ $true }
               Label='User Added to Global Security Group'; Severity='high'; Score=15 },
            @{ Log='Security'; Id=4732; Filter={ $true }
               Label='User Added to Local Security Group'; Severity='high'; Score=15 },
            @{ Log='Security'; Id=4756; Filter={ $true }
               Label='User Added to Universal Security Group'; Severity='high'; Score=15 },
            @{ Log='Security'; Id=4698; Filter={ $true }
               Label='Scheduled Task Created'; Severity='medium'; Score=10 },
            @{ Log='Security'; Id=4648; Filter={ $true }
               Label='Explicit Credential Logon (PtH indicator)'; Severity='high'; Score=20 },
            @{ Log='System';   Id=7045; Filter={ $true }
               Label='New Service Installed'; Severity='high'; Score=15 },
            @{ Log='Security'; Id=5136
               Filter={ $_.Properties[8].Value -match 'Group-Policy-Container' }
               Label='GPO Object Modified'; Severity='high'; Score=20 }
        )

        $scriptBlock = {
            param($checks, $since)
            $results = @()
            foreach ($chk in $checks) {
                try {
                    $evts = Get-WinEvent -FilterHashtable @{
                        LogName   = $chk.Log
                        Id        = $chk.Id
                        StartTime = $since
                    } -ErrorAction SilentlyContinue
                    if ($evts) {
                        $matched = $evts | Where-Object $chk.Filter
                        foreach ($e in ($matched | Select-Object -First 5)) {
                            $results += [PSCustomObject]@{
                                Label    = $chk.Label
                                Severity = $chk.Severity
                                Score    = $chk.Score
                                Time     = $e.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss')
                                Message  = $e.Message.Substring(0,[Math]::Min(300,$e.Message.Length))
                            }
                        }
                    }
                } catch {}
            }
            return $results
        }

        try {
            $evtResults = if ($DCHostname -eq $env:COMPUTERNAME -or $DCHostname -eq 'localhost') {
                & $scriptBlock -checks $eventChecks -since $evtSince
            } else {
                Invoke-Command -ComputerName $DCHostname -ScriptBlock $scriptBlock `
                               -ArgumentList $eventChecks, $evtSince -ErrorAction Stop
            }
            foreach ($r in $evtResults) {
                $adScore += $r.Score
                $eventFindings.Add([PSCustomObject]@{
                    Source   = "EventLog ($DCHostname)"
                    Severity = $r.Severity
                    TTP      = $r.Label
                    Finding  = $r.Message
                    Host     = $DCHostname
                    Time     = $r.Time
                })
            }
            Write-Host "[AD-Det]   -> $($eventFindings.Count) suspicious events found on DC" -ForegroundColor Green
        } catch {
            Write-Host "[AD-Det] Could not query $DCHostname event logs: $_" -ForegroundColor Yellow
            Write-Host "[AD-Det] Ensure PSRemoting is enabled or run locally on the DC." -ForegroundColor Yellow
        }
    } else {
        Write-Host "[AD-Det] No DCHostname provided -- skipping direct event log query" -ForegroundColor Gray
        Write-Host "[AD-Det] Re-run with -DCHostname <dc-hostname> for deeper detection" -ForegroundColor Gray
    }

    # Combine all findings
    foreach ($f in $eventFindings) { $findings.Add($f) }

    # =========================================================================
    # SCORE + CONSOLE OUTPUT
    # =========================================================================
    $threatLevel = switch ($true) {
        ($adScore -ge 100) { 'CRITICAL - Active AD compromise likely' }
        ($adScore -ge 50)  { 'HIGH - Significant AD attack indicators' }
        ($adScore -ge 20)  { 'MEDIUM - Suspicious AD activity' }
        ($adScore -gt 0)   { 'LOW - Minor indicators' }
        default            { 'CLEAN - No AD attack indicators found' }
    }
    $tlColor = switch ($true) {
        ($adScore -ge 100) { 'Red' }
        ($adScore -ge 50)  { 'Red' }
        ($adScore -ge 20)  { 'Yellow' }
        ($adScore -gt 0)   { 'Yellow' }
        default            { 'Green' }
    }

    Write-Host ""
    Write-Host "  AD THREAT SCORE: $adScore  |  $threatLevel" -ForegroundColor $tlColor
    Write-Host ""
    if ($findings.Count -gt 0) {
        $findings | Sort-Object { switch($_.Severity){'critical'{0}'high'{1}'medium'{2}default{3}} } |
            Select-Object -First 10 | ForEach-Object {
                $col = switch ($_.Severity) { 'critical' {'Red'} 'high' {'Yellow'} default {'White'} }
                Write-Host ("  [{0,-12}] {1,-35} {2}" -f $_.Severity.ToUpper(), $_.TTP, $_.Host) -ForegroundColor $col
            }
    }

    # =========================================================================
    # HTML REPORT
    # =========================================================================
    $ts      = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $outFile = Join-Path $OutputPath "AD_AttackDetector_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"

    $findRows = foreach ($f in ($findings | Sort-Object { switch($_.Severity){'critical'{0}'high'{1}'medium'{2}default{3}} })) {
        $cls = switch ($f.Severity) { 'critical' {'crit'} 'high' {'high'} 'medium' {'med'} default {''} }
        "<tr class='$cls'>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.Time))</td>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.Source))</td>
          <td><span class='sev $cls'>$([System.Web.HttpUtility]::HtmlEncode($f.Severity))</span></td>
          <td><strong>$([System.Web.HttpUtility]::HtmlEncode($f.TTP))</strong></td>
          <td style='font-size:.8em'>$([System.Web.HttpUtility]::HtmlEncode($f.Finding))</td>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.Host))</td>
        </tr>"
    }

    $scoreColor = if ($adScore -ge 50) { '#ff5252' } elseif ($adScore -ge 20) { '#ffeb3b' } else { '#69ff47' }

    $html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>AD Attack Detector</title>
<style>
  body { font-family:'Consolas',monospace; background:#0a0c12; color:#cdd6f4; margin:0; padding:0; }
  .hdr { background:linear-gradient(135deg,#0d1117,#1a0005); border-bottom:3px solid #ff5252; padding:24px 32px; }
  .hdr h1 { margin:0; color:#ff5252; font-size:1.7em; letter-spacing:2px; }
  .hdr .sub { color:#6c7086; font-size:.85em; margin-top:4px; }
  .score-box { margin:20px 32px; background:#0d1117; border:2px solid $scoreColor;
               border-radius:8px; padding:20px 32px; display:inline-block; }
  .score-box .num { font-size:3em; font-weight:bold; color:$scoreColor; }
  .score-box .lbl { color:#6c7086; font-size:.9em; margin-top:4px; }
  .score-box .threat { color:$scoreColor; font-size:1.1em; font-weight:bold; margin-top:8px; }
  .stat-grid { display:flex; gap:16px; padding:8px 32px 16px; flex-wrap:wrap; }
  .stat { background:#0d1117; border:1px solid #1e2a3a; border-radius:6px; padding:10px 18px; min-width:110px; text-align:center; }
  .stat .val { font-size:1.8em; font-weight:bold; }
  .stat .lbl { font-size:.7em; color:#6c7086; }
  .crit .val,.crit { color:#ff5252; } .high .val,.high { color:#ff9800; }
  .med .val,.med { color:#ffeb3b; }
  section { padding:12px 32px 24px; }
  h2 { color:#ff5252; border-bottom:1px solid #1e2a3a; padding-bottom:6px; font-size:1.05em; letter-spacing:1px; }
  table { width:100%; border-collapse:collapse; font-size:.82em; }
  th { background:#0d1117; color:#ff5252; padding:8px 10px; text-align:left; border-bottom:2px solid #ff5252; white-space:nowrap; }
  td { padding:6px 10px; border-bottom:1px solid #1e2a3a; vertical-align:top; word-break:break-word; }
  tr.crit td { background:#1a0505; border-left:3px solid #ff5252; }
  tr.high td { background:#1a0f00; border-left:3px solid #ff9800; }
  tr.med  td { background:#1a1800; border-left:3px solid #ffeb3b; }
  tr:hover td { background:#131a28; }
  .sev { border-radius:3px; padding:1px 6px; font-size:.78em; font-weight:bold; background:#1e2a3a; }
  .sev.crit { background:#ff5252; color:#fff; } .sev.high { background:#ff9800; color:#000; }
  .sev.med  { background:#ffeb3b; color:#000; }
</style></head><body>
<div class="hdr">
  <h1>&#x1F6E1; AD ATTACK DETECTOR</h1>
  <div class="sub">Generated: $ts &nbsp;|&nbsp; V1 lookback: ${AlertLookbackHours}h$(if ($DCHostname) { " &nbsp;|&nbsp; DC: $DCHostname" })</div>
</div>
<div class="score-box">
  <div class="num">$adScore</div>
  <div class="lbl">AD THREAT SCORE</div>
  <div class="threat">$threatLevel</div>
</div>
<div class="stat-grid">
  <div class="stat crit"><div class="val">$(($findings | Where-Object {$_.Severity -eq 'critical'}).Count)</div><div class="lbl">Critical</div></div>
  <div class="stat high"><div class="val">$(($findings | Where-Object {$_.Severity -eq 'high'}).Count)</div><div class="lbl">High</div></div>
  <div class="stat med"><div class="val">$(($findings | Where-Object {$_.Severity -eq 'medium'}).Count)</div><div class="lbl">Medium</div></div>
  <div class="stat"><div class="val">$($findings.Count)</div><div class="lbl">Total Findings</div></div>
</div>
<section>
  <h2>&#x25B6; AD ATTACK FINDINGS</h2>
  <table><thead><tr><th>Time</th><th>Source</th><th>Severity</th><th>TTP / Event</th><th>Detail</th><th>Host</th></tr></thead>
  <tbody>$($findRows -join '')</tbody></table>
</section>
</body></html>
"@

    $html | Out-File -FilePath $outFile -Encoding UTF8
    Write-Host "[AD-Det] Report saved: $outFile" -ForegroundColor Green
    Write-Host ""
    if ($OpenReport) { Start-Process $outFile }
    return $findings
}

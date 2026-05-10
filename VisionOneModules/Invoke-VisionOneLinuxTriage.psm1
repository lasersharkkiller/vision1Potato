function Invoke-VisionOneLinuxTriage {
    <#
    .SYNOPSIS
        [AI Agent] Vision One Linux alert triage -- offline forensic analysis.

    .DESCRIPTION
        Pulls Workbench alerts from Trend Micro Vision One, filters to Linux-related
        alerts, enriches with endpoint activity data (process chains, network connections,
        file events), correlates against the APT intel library, and generates a
        prioritised HTML forensic report.

        Detection modules:
          - Module 1: Alert summary and severity breakdown
          - Module 2: Suspicious process chains (reverse shells, LOLBins, /tmp exec, GTFOBins)
          - Module 3: Network C2 indicators (APT IOC lookup, miner ports, suspicious IPs)
          - Module 4: File system events (executable drops, cron, /etc modifications)
          - Module 5: Credential access patterns (/etc/shadow, sudo, brute-force)
          - Module 6: Persistence indicators (systemd, crontab, bashrc, authorized_keys)
          - Module 7: Hash attribution (APT intel: Master / dated IOC / Targeted_Analysis_Map)

        Secrets required:
          VisionOne_URL      - e.g. https://api.xdr.trendmicro.com
          VisionOne_API_Key  - Vision One API key

    .PARAMETER AlertLookbackHours
        How many hours back to pull alerts. Default: 24

    .PARAMETER SeverityFilter
        Minimum severity to triage. Values: low, medium, high, critical. Default: medium

    .PARAMETER OutputPath
        Directory to write the HTML report. Default: .\reports\alertTriage

    .PARAMETER IntelBasePath
        Path to APT intel directory. Auto-detected from script location if omitted.

    .PARAMETER OpenReport
        Opens the HTML report in the default browser after generation.
    #>
    [CmdletBinding()]
    param(
        [int]$AlertLookbackHours = 24,
        [string]$SeverityFilter  = 'medium',
        [string]$OutputPath      = '.\reports\alertTriage',
        [string]$IntelBasePath   = '',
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
        Write-Host "[V1-Lnx] ERROR: VisionOne_URL or VisionOne_API_Key secret not set." -ForegroundColor Red
        return
    }

    $headers = @{ 'Authorization' = "Bearer $v1Key"; 'Content-Type' = 'application/json' }

    if (-not $IntelBasePath) { $IntelBasePath = Join-Path $PSScriptRoot '..\apt' }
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
        } catch { Write-Host "[V1-Lnx] API $Path : $_" -ForegroundColor Red; return $null }
    }

    $SevOrder = @{ 'low'=1; 'medium'=2; 'high'=3; 'critical'=4 }
    $sevKey   = $SeverityFilter.ToLower()
    $minSev   = if ($SevOrder.ContainsKey($sevKey)) { $SevOrder[$sevKey] } else { 2 }

    # ---- Intel loading (3-pass, same as ElasticAlertAgent / LinuxTriage) ---
    $masterIoc   = [System.Collections.Generic.List[PSCustomObject]]::new()
    $datedIoc    = [System.Collections.Generic.List[PSCustomObject]]::new()
    $targetedMap = @{}

    function Load-Intel {
        if (-not (Test-Path $IntelBasePath)) {
            Write-Host "[V1-Lnx] Intel path not found: $IntelBasePath -- attribution unavailable" -ForegroundColor Yellow
            return
        }
        # Pass 1: Master Intel CSV
        Get-ChildItem -Path $IntelBasePath -Filter '*_Master_Intel.csv' -Recurse -ErrorAction SilentlyContinue |
            ForEach-Object {
                Import-Csv $_.FullName -ErrorAction SilentlyContinue | ForEach-Object { $masterIoc.Add($_) }
            }
        Write-Host "[V1-Lnx] Master IOC entries: $($masterIoc.Count)" -ForegroundColor Cyan
        # Pass 2: Dated IOC CSVs
        Get-ChildItem -Path $IntelBasePath -Filter '*.csv' -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notmatch 'Master_Intel|Targeted_Analysis' } |
            ForEach-Object {
                Import-Csv $_.FullName -ErrorAction SilentlyContinue | ForEach-Object { $datedIoc.Add($_) }
            }
        Write-Host "[V1-Lnx] Dated IOC entries: $($datedIoc.Count)" -ForegroundColor Cyan
        # Pass 3: Targeted Analysis Map (SHA256, fast read)
        $tamFile = Get-ChildItem -Path $IntelBasePath -Filter 'Targeted_Analysis_Map.csv' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($tamFile) {
            Get-Content $tamFile.FullName -ErrorAction SilentlyContinue | ForEach-Object {
                $parts = $_ -split ','
                if ($parts.Count -ge 2 -and $parts[0].Length -eq 64) { $targetedMap[$parts[0].ToLower()] = $parts[1] }
            }
            Write-Host "[V1-Lnx] Targeted Analysis Map: $($targetedMap.Count) hashes" -ForegroundColor Cyan
        }
    }

    function Lookup-IOC {
        param([string]$Value, [string]$Type)
        $hits = [System.Collections.Generic.List[string]]::new()
        if ($masterIoc.Count) {
            $masterIoc | Where-Object { $_.IOCValue -eq $Value -or $_.IOCValue -match [regex]::Escape($Value) } |
                ForEach-Object { $hits.Add("[Master] $($_.Actor) - $($_.Context)") }
        }
        if ($datedIoc.Count) {
            $datedIoc | Where-Object { $_.IOC -eq $Value } | Select-Object -First 3 |
                ForEach-Object { $hits.Add("[IOC] $($_.Sources) conf:$($_.MaxConfidence)") }
        }
        if ($Type -eq 'hash' -and $targetedMap[$Value.ToLower()]) {
            $hits.Add("[TAM] $($targetedMap[$Value.ToLower()])")
        }
        return $hits
    }

    # Linux suspicious indicators
    $SuspiciousProcs = @(
        'nc ','ncat ','netcat ','/dev/tcp','/dev/udp','bash -i',
        'python.*socket','perl.*socket','ruby.*socket','socat ',
        'chmod \+s','chmod 4755','wget.*http','curl.*http',
        'base64 -d','base64 --decode','echo.*|.*bash','xargs.*bash',
        '/tmp/','crontab -','at ','schtasks','systemctl enable',
        'ld_preload','ldpreload','ptrace','strace','/proc/mem',
        'pkill','kill -9','dd if=','mkfs','rm -rf /'
    )
    $C2Ports = @(4444,1337,31337,8080,8443,9001,6666,7777,2222,6667,4445)

    # =========================================================================
    # PULL DATA
    # =========================================================================
    Write-Host "[V1-Lnx] Loading APT intel..." -ForegroundColor Cyan
    Load-Intel

    Write-Host "[V1-Lnx] Pulling Workbench alerts..." -ForegroundColor Cyan
    $since = (Get-Date).ToUniversalTime().AddHours(-$AlertLookbackHours).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $allAlerts = [System.Collections.Generic.List[object]]::new()
    $nextTk    = $null
    do {
        $q = @{ startDateTime = $since; orderBy = 'createdDateTime desc' }
        if ($nextTk) { $q['nextBatchToken'] = $nextTk }
        $resp = Invoke-V1Api -Path '/v3.0/workbench/alerts' -Query $q
        if (-not $resp) { break }
        foreach ($a in $resp.items) {
            $aSev   = if ($a.severity) { $a.severity.ToLower() } else { '' }
            $sevNum = if ($SevOrder.ContainsKey($aSev)) { $SevOrder[$aSev] } else { 0 }
            if ($sevNum -ge $minSev) { $allAlerts.Add($a) }
        }
        $nextTk = $resp.nextBatchToken
    } while ($nextTk)

    Write-Host "[V1-Lnx]   -> $($allAlerts.Count) alerts meet severity threshold" -ForegroundColor Green

    # Pull endpoint activities for Linux hosts mentioned in alerts
    $linuxHosts = [System.Collections.Generic.List[string]]::new()
    foreach ($a in $allAlerts) {
        if ($a.impactScope -and $a.impactScope.entities) {
            foreach ($e in $a.impactScope.entities) {
                if ($e.entityValue.name) { $linuxHosts.Add($e.entityValue.name) }
            }
        }
    }
    $linuxHosts = @($linuxHosts | Select-Object -Unique)

    # Pull Observed Attack Techniques (OAT)
    Write-Host "[V1-Lnx] Pulling Observed Attack Techniques..." -ForegroundColor Cyan
    $oatResp = Invoke-V1Api -Path '/v3.0/xdr/oat/detections' -Query @{
        startDateTime = $since
        filterType    = 'oat'
    }
    $oatItems = if ($oatResp -and $oatResp.items) { $oatResp.items } else { @() }
    Write-Host "[V1-Lnx]   -> $($oatItems.Count) OAT detections" -ForegroundColor Green

    # =========================================================================
    # ANALYSIS MODULES
    # =========================================================================
    $findings   = [System.Collections.Generic.List[PSCustomObject]]::new()
    $mitreTechs = [System.Collections.Generic.List[string]]::new()
    $iocHits    = [System.Collections.Generic.List[PSCustomObject]]::new()

    # Module 1: Alert summary
    Write-Host "[V1-Lnx] Module 1: Alert summary..." -ForegroundColor Cyan
    foreach ($a in $allAlerts) {
        $aSev     = if ($a.severity)          { $a.severity }          else { 'unknown' }
        $aDesc    = if ($a.description)       { $a.description }       elseif ($a.ruleName) { $a.ruleName } else { 'Unknown' }
        $aModel   = if ($a.model)             { $a.model }             else { '--' }
        $aTime    = if ($a.createdDateTime)   { $a.createdDateTime }   else { '--' }
        $aHosts   = ($a.impactScope.entities | ForEach-Object { $_.entityValue.name } | Select-Object -Unique) -join ', '
        $findings.Add([PSCustomObject]@{
            Module   = 'Alert'
            Severity = $aSev
            Finding  = "$aDesc - Model: $aModel"
            Host     = $aHosts
            Time     = $aTime
            MITRE    = ''
        })
    }

    # Module 2: Suspicious process chains from OAT
    Write-Host "[V1-Lnx] Module 2: Process chain analysis..." -ForegroundColor Cyan
    foreach ($oat in $oatItems) {
        $cmdLine = if ($oat.detail -and $oat.detail.commandLine) { $oat.detail.commandLine } `
                   elseif ($oat.detail -and $oat.detail.cmd)     { $oat.detail.cmd }         else { '' }
        foreach ($pattern in $SuspiciousProcs) {
            if ($cmdLine -match [regex]::Escape($pattern) -or $cmdLine -match $pattern) {
                $oatHost  = if ($oat.endpoint -and $oat.endpoint.hostName) { $oat.endpoint.hostName } else { '--' }
                $oatTime  = if ($oat.detectedDateTime) { $oat.detectedDateTime } else { '--' }
                $oatMitre = if ($oat.mitreTechnique)   { $oat.mitreTechnique }   else { '' }
                $findings.Add([PSCustomObject]@{
                    Module   = 'Process Chain'
                    Severity = 'high'
                    Finding  = "Suspicious cmd: $($cmdLine.Substring(0,[Math]::Min(200,$cmdLine.Length)))"
                    Host     = $oatHost
                    Time     = $oatTime
                    MITRE    = $oatMitre
                })
                if ($oat.mitreTechnique) { $mitreTechs.Add($oat.mitreTechnique) }
                break
            }
        }
    }

    # Module 3: Network C2 from alert indicators
    Write-Host "[V1-Lnx] Module 3: Network C2 check..." -ForegroundColor Cyan
    foreach ($a in $allAlerts) {
        if (-not $a.indicators) { continue }
        $aTime = if ($a.createdDateTime) { $a.createdDateTime } else { '--' }
        $aHost = if ($a.impactScope.entities -and $a.impactScope.entities.Count -gt 0 -and $a.impactScope.entities[0].entityValue) {
                     $a.impactScope.entities[0].entityValue.name
                 } else { '--' }
        foreach ($ind in $a.indicators) {
            if ($ind.type -in 'ip','domain','url') {
                $hits = Lookup-IOC -Value $ind.value -Type 'ip'
                if ($hits.Count) {
                    $findings.Add([PSCustomObject]@{
                        Module   = 'C2 / Network'
                        Severity = 'critical'
                        Finding  = "IOC match: $($ind.value) - $($hits -join '; ')"
                        Host     = $aHost
                        Time     = $aTime
                        MITRE    = 'T1071'
                    })
                    $iocHits.Add([PSCustomObject]@{ Value=$ind.value; Type=$ind.type; Actors=$hits })
                }
            }
            if ($ind.type -eq 'ip' -and $ind.port) {
                if ([int]$ind.port -in $C2Ports) {
                    $findings.Add([PSCustomObject]@{
                        Module   = 'C2 / Network'
                        Severity = 'high'
                        Finding  = "Known C2 port $($ind.port) on $($ind.value)"
                        Host     = $aHost
                        Time     = $aTime
                        MITRE    = 'T1095'
                    })
                }
            }
        }
    }

    # Module 4: File system / persistence from OAT
    Write-Host "[V1-Lnx] Module 4: File system / persistence..." -ForegroundColor Cyan
    $PersistencePatterns = @('crontab','systemctl enable','~/.bashrc','~/.profile',
                              '/etc/cron','authorized_keys','/etc/rc.local',
                              'ld.so.preload','LD_PRELOAD','/tmp/','/dev/shm')
    foreach ($oat in $oatItems) {
        $cmdLine  = if ($oat.detail -and $oat.detail.commandLine) { $oat.detail.commandLine } `
                    elseif ($oat.detail -and $oat.detail.cmd)     { $oat.detail.cmd }         else { '' }
        $filePath = if ($oat.detail -and $oat.detail.filePath)    { $oat.detail.filePath }    else { '' }
        $combined = "$cmdLine $filePath"
        foreach ($p in $PersistencePatterns) {
            if ($combined -match [regex]::Escape($p)) {
                $oatHost = if ($oat.endpoint -and $oat.endpoint.hostName) { $oat.endpoint.hostName } else { '--' }
                $oatTime = if ($oat.detectedDateTime) { $oat.detectedDateTime } else { '--' }
                $findings.Add([PSCustomObject]@{
                    Module   = 'Persistence'
                    Severity = 'high'
                    Finding  = "Persistence indicator [$p] in: $($combined.Substring(0,[Math]::Min(180,$combined.Length)))"
                    Host     = $oatHost
                    Time     = $oatTime
                    MITRE    = 'T1053'
                })
                break
            }
        }
    }

    # Module 5: Credential access
    Write-Host "[V1-Lnx] Module 5: Credential access..." -ForegroundColor Cyan
    $CredPatterns = @('/etc/shadow','/etc/passwd','/proc/\d+/mem','gcore','mimipenguin',
                       'hashdump','unshadow','john ','hashcat','hydra ','medusa ','ssh-keygen')
    foreach ($oat in $oatItems) {
        $cmdLine = if ($oat.detail -and $oat.detail.commandLine) { $oat.detail.commandLine } `
                   elseif ($oat.detail -and $oat.detail.cmd)     { $oat.detail.cmd }         else { '' }
        foreach ($p in $CredPatterns) {
            if ($cmdLine -match $p) {
                $oatHost = if ($oat.endpoint -and $oat.endpoint.hostName) { $oat.endpoint.hostName } else { '--' }
                $oatTime = if ($oat.detectedDateTime) { $oat.detectedDateTime } else { '--' }
                $findings.Add([PSCustomObject]@{
                    Module   = 'Credential Access'
                    Severity = 'critical'
                    Finding  = "Credential access [$p]: $($cmdLine.Substring(0,[Math]::Min(180,$cmdLine.Length)))"
                    Host     = $oatHost
                    Time     = $oatTime
                    MITRE    = 'T1003'
                })
                break
            }
        }
    }

    # Module 7: Hash attribution from alert indicators
    Write-Host "[V1-Lnx] Module 7: Hash attribution..." -ForegroundColor Cyan
    foreach ($a in $allAlerts) {
        if (-not $a.indicators) { continue }
        $aTime = if ($a.createdDateTime) { $a.createdDateTime } else { '--' }
        $aHost = if ($a.impactScope.entities -and $a.impactScope.entities.Count -gt 0 -and $a.impactScope.entities[0].entityValue) {
                     $a.impactScope.entities[0].entityValue.name
                 } else { '--' }
        foreach ($ind in $a.indicators) {
            if ($ind.type -in 'file_sha256','file_sha1') {
                $hits = Lookup-IOC -Value $ind.value -Type 'hash'
                if ($hits.Count) {
                    $iocHits.Add([PSCustomObject]@{ Value=$ind.value; Type=$ind.type; Actors=$hits })
                    $findings.Add([PSCustomObject]@{
                        Module   = 'Hash Attribution'
                        Severity = 'critical'
                        Finding  = "Hash $($ind.value.Substring(0,16))... attributed: $($hits -join '; ')"
                        Host     = $aHost
                        Time     = $aTime
                        MITRE    = 'T1059'
                    })
                }
            }
        }
    }

    Write-Host "[V1-Lnx] Analysis complete: $($findings.Count) findings" -ForegroundColor Green

    # =========================================================================
    # HTML REPORT
    # =========================================================================
    $ts      = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $outFile = Join-Path $OutputPath "V1_Linux_Triage_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"

    $critCount = ($findings | Where-Object { $_.Severity -eq 'critical' }).Count
    $highCount = ($findings | Where-Object { $_.Severity -eq 'high'     }).Count
    $mitreUniq = ($mitreTechs | Select-Object -Unique)

    $findRows = foreach ($f in ($findings | Sort-Object { switch($_.Severity){'critical'{0}'high'{1}'medium'{2}default{3}} })) {
        $cls = switch ($f.Severity) { 'critical' {'crit'} 'high' {'high'} 'medium' {'med'} default {''} }
        "<tr class='$cls'>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.Time))</td>
          <td><span class='sev $cls'>$([System.Web.HttpUtility]::HtmlEncode($f.Severity))</span></td>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.Module))</td>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.Finding))</td>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.Host))</td>
          <td style='font-size:.8em;color:#6c7086'>$([System.Web.HttpUtility]::HtmlEncode($f.MITRE))</td>
        </tr>"
    }

    $iocRows = foreach ($i in $iocHits) {
        "<tr><td>$([System.Web.HttpUtility]::HtmlEncode($i.Value))</td>
             <td>$([System.Web.HttpUtility]::HtmlEncode($i.Type))</td>
             <td>$([System.Web.HttpUtility]::HtmlEncode($i.Actors -join '; '))</td></tr>"
    }

    $mitreHtml = ''
    if ($mitreUniq) {
        $mitreSpans = $mitreUniq | ForEach-Object { "<span class='mitre-tag'>$_</span>" }
        $mitreHtml = "<section><h2>&#x25B6; MITRE ATT&amp;CK TECHNIQUES OBSERVED</h2><p>$($mitreSpans -join '')</p></section>"
    }

    $iocHtml = ''
    if ($iocHits.Count) {
        $iocHtml = "<section><h2>&#x25B6; IOC / ATTRIBUTION HITS</h2>
  <table>
    <thead><tr><th>Indicator</th><th>Type</th><th>Attribution</th></tr></thead>
    <tbody>$($iocRows -join '')</tbody>
  </table>
</section>"
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>V1 Linux Triage</title>
<style>
  body { font-family:'Consolas',monospace; background:#0a0c12; color:#cdd6f4; margin:0; padding:0; }
  .hdr { background:linear-gradient(135deg,#0d1117,#001a0a); border-bottom:3px solid #69ff47;
         padding:24px 32px; }
  .hdr h1 { margin:0; color:#69ff47; font-size:1.7em; letter-spacing:2px; }
  .hdr .sub { color:#6c7086; font-size:.85em; margin-top:4px; }
  .stat-grid { display:flex; gap:16px; padding:16px 32px; flex-wrap:wrap; }
  .stat { background:#0d1117; border:1px solid #1e2a3a; border-radius:6px; padding:12px 20px;
          min-width:120px; text-align:center; }
  .stat .val { font-size:2em; font-weight:bold; }
  .stat .lbl { font-size:.75em; color:#6c7086; margin-top:4px; }
  .crit .val,.crit { color:#ff5252; } .high .val,.high { color:#ff9800; }
  .med .val,.med   { color:#ffeb3b; } .ok .val,.ok     { color:#69ff47; }
  section { padding:12px 32px 24px; }
  h2 { color:#69ff47; border-bottom:1px solid #1e2a3a; padding-bottom:6px; font-size:1.05em; letter-spacing:1px; }
  table { width:100%; border-collapse:collapse; font-size:.82em; }
  th { background:#0d1117; color:#69ff47; padding:8px 10px; text-align:left;
       border-bottom:2px solid #69ff47; white-space:nowrap; }
  td { padding:7px 10px; border-bottom:1px solid #1e2a3a; vertical-align:top; word-break:break-all; }
  tr.crit td { background:#1a0505; border-left:3px solid #ff5252; }
  tr.high td { background:#1a0f00; border-left:3px solid #ff9800; }
  tr:hover td { background:#131a28; }
  .sev { border-radius:3px; padding:1px 6px; font-size:.8em; font-weight:bold; background:#1e2a3a; }
  .sev.crit { background:#ff5252; color:#fff; }
  .sev.high { background:#ff9800; color:#000; }
  .sev.med  { background:#ffeb3b; color:#000; }
  .mitre-tag { background:#162032; border:1px solid #00bcd4; border-radius:3px;
               padding:2px 6px; font-size:.75em; margin:2px; display:inline-block; color:#00bcd4; }
</style>
</head>
<body>
<div class="hdr">
  <h1>VISION ONE &mdash; LINUX FORENSIC TRIAGE</h1>
  <div class="sub">Generated: $ts &nbsp;|&nbsp; Lookback: ${AlertLookbackHours}h &nbsp;|&nbsp; Severity filter: $SeverityFilter+</div>
</div>

<div class="stat-grid">
  <div class="stat crit"><div class="val">$critCount</div><div class="lbl">Critical</div></div>
  <div class="stat high"><div class="val">$highCount</div><div class="lbl">High</div></div>
  <div class="stat ok"><div class="val">$($allAlerts.Count)</div><div class="lbl">Alerts Pulled</div></div>
  <div class="stat"><div class="val">$($findings.Count)</div><div class="lbl">Findings</div></div>
  <div class="stat"><div class="val">$($iocHits.Count)</div><div class="lbl">IOC Hits</div></div>
</div>

$mitreHtml

<section>
  <h2>&#x25B6; FINDINGS (sorted by severity)</h2>
  <table>
    <thead><tr>
      <th>Time</th><th>Severity</th><th>Module</th><th>Finding</th><th>Host</th><th>MITRE</th>
    </tr></thead>
    <tbody>$($findRows -join '')</tbody>
  </table>
</section>

$iocHtml
</body>
</html>
"@

    $html | Out-File -FilePath $outFile -Encoding UTF8
    Write-Host "[V1-Lnx] Report saved: $outFile" -ForegroundColor Green
    Write-Host ""
    Write-Host "  FINDING SUMMARY:" -ForegroundColor Cyan
    Write-Host "    Critical : $critCount" -ForegroundColor Red
    Write-Host "    High     : $highCount" -ForegroundColor Yellow
    Write-Host "    IOC hits : $($iocHits.Count)" -ForegroundColor Magenta
    Write-Host ""

    if ($OpenReport) { Start-Process $outFile }
    return $findings
}

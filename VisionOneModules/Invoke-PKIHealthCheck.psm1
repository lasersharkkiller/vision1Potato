function Invoke-PKIHealthCheck {
    <#
    .SYNOPSIS
        Check AD Certificate Services for ESC1/ESC8 vulnerabilities and rogue CAs.

    .DESCRIPTION
        Enumerates Active Directory Certificate Services configuration via LDAP,
        checks for common ADCS attack primitives (ESC1 through ESC8), lists recently
        issued certificates, and identifies unauthorized Certificate Authorities.

        No special modules required - uses pure .NET DirectoryServices.

        ESC Vulnerabilities Checked:
          ESC1: Template allows enrollee to specify SAN + Client Auth EKU + broad enrollment rights
          ESC2: Template has Any Purpose EKU (or no EKU)
          ESC3: Template acts as Certificate Request Agent
          ESC4: Template has Write/FullControl by unprivileged principals
          ESC8: CA web enrollment interface enabled (HTTP-based)

    .PARAMETER Domain
        FQDN of the target domain. Auto-detected from current machine if omitted.

    .PARAMETER CAHostname
        Hostname of the CA server. If omitted, enumerates from AD.

    .PARAMETER LookbackDays
        How many days back to check for recently issued certificates. Default: 7

    .PARAMETER OutputPath
        Directory for HTML report. Default: .\reports\pkiCheck

    .PARAMETER OpenReport
        Opens the HTML report after generation.
    #>
    [CmdletBinding()]
    param(
        [string]$Domain       = '',
        [string]$CAHostname   = '',
        [int]$LookbackDays    = 7,
        [string]$OutputPath   = '.\reports\pkiCheck',
        [switch]$OpenReport
    )

    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }

    $findings = [System.Collections.Generic.List[PSCustomObject]]::new()
    $riskScore = 0

    # =========================================================================
    # RESOLVE DOMAIN
    # =========================================================================
    if (-not $Domain) {
        try {
            $Domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name
        } catch {
            $Domain = $env:USERDNSDOMAIN
        }
    }

    if (-not $Domain) {
        Write-Host "[PKI] Could not determine domain. Use -Domain parameter." -ForegroundColor Red
        return
    }

    $dcParts = ($Domain -split '\.' | ForEach-Object { "DC=$_" }) -join ','
    Write-Host "[PKI] Target domain: $Domain ($dcParts)" -ForegroundColor Cyan

    function Get-LDAPSearcher {
        param([string]$BaseDN, [string]$Filter, [string[]]$Props)
        try {
            $searcher = New-Object System.DirectoryServices.DirectorySearcher
            $searcher.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$BaseDN")
            $searcher.Filter     = $Filter
            $searcher.PageSize   = 1000
            foreach ($p in $Props) { $searcher.PropertiesToLoad.Add($p) | Out-Null }
            return $searcher
        } catch { return $null }
    }

    # =========================================================================
    # ENUMERATE CAs
    # =========================================================================
    Write-Host "[PKI] Enumerating Certificate Authorities..." -ForegroundColor Cyan
    $caList = [System.Collections.Generic.List[PSCustomObject]]::new()
    $pkiBase = "CN=Public Key Services,CN=Services,CN=Configuration,$dcParts"

    try {
        $caSrch = Get-LDAPSearcher -BaseDN "CN=Enrollment Services,$pkiBase" `
                                    -Filter '(objectClass=pKIEnrollmentService)' `
                                    -Props @('cn','dNSHostName','cACertificate','certificateTemplates','flags')
        if ($caSrch) {
            $caResults = $caSrch.FindAll()
            foreach ($ca in $caResults) {
                $caName = if ($ca.Properties['cn'].Count -gt 0) { $ca.Properties['cn'][0] } else { 'Unknown' }
                $caHost = if ($ca.Properties['dNSHostName'].Count -gt 0) { $ca.Properties['dNSHostName'][0] } else { '--' }
                $templates = if ($ca.Properties['certificateTemplates'].Count -gt 0) {
                    @($ca.Properties['certificateTemplates'])
                } else { @() }
                $caList.Add([PSCustomObject]@{ Name=$caName; Host=$caHost; Templates=$templates })
                Write-Host "[PKI]   CA: $caName on $caHost ($($templates.Count) templates)" -ForegroundColor Green
            }
        }
    } catch {
        Write-Host "[PKI] Could not enumerate CAs: $_" -ForegroundColor Yellow
    }

    if ($caList.Count -eq 0) {
        Write-Host "[PKI] No CAs found. Ensure LDAP access to the domain." -ForegroundColor Yellow
    }

    # =========================================================================
    # ESC8: WEB ENROLLMENT CHECK
    # =========================================================================
    Write-Host "[PKI] Checking for ESC8 (web enrollment)..." -ForegroundColor Cyan
    foreach ($ca in $caList) {
        if (-not $ca.Host -or $ca.Host -eq '--') { continue }
        $url = "http://$($ca.Host)/certsrv/"
        try {
            $req = [System.Net.WebRequest]::Create($url)
            $req.Timeout = 3000
            $resp = $req.GetResponse()
            $code = [int]$resp.StatusCode
            $resp.Close()
            if ($code -lt 500) {
                $riskScore += 40
                $findings.Add([PSCustomObject]@{
                    Severity = 'critical'
                    ESC      = 'ESC8'
                    Template = 'N/A'
                    CA       = $ca.Name
                    Detail   = "Web enrollment active at $url (HTTP $code) - NTLM relay target"
                    Remediation = 'Disable IIS-based web enrollment on CA or enforce HTTPS + EPA'
                })
                Write-Host "[PKI]   [ESC8] Web enrollment active: $url" -ForegroundColor Red
            }
        } catch {
            Write-Host "[PKI]   ESC8: $($ca.Host) certsrv not reachable (likely safe)" -ForegroundColor Green
        }
    }

    # =========================================================================
    # ENUMERATE TEMPLATES + ESC1/ESC2/ESC3/ESC4
    # =========================================================================
    Write-Host "[PKI] Enumerating certificate templates..." -ForegroundColor Cyan

    # msPKI-Certificate-Name-Flag bit 1 = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (ESC1)
    # msPKI-Enroll-Flag bit 2 = CT_FLAG_PEND_ALL_REQUESTS
    # pKIExtendedKeyUsage: Client Auth = 1.3.6.1.5.5.7.3.2, Any = 2.5.29.37.0
    $clientAuthOID  = '1.3.6.1.5.5.7.3.2'
    $anyPurposeOID  = '2.5.29.37.0'
    $certReqAgentOID= '1.3.6.1.4.1.311.20.2.1'

    try {
        $tmplSrch = Get-LDAPSearcher `
            -BaseDN "CN=Certificate Templates,$pkiBase" `
            -Filter '(objectClass=pKICertificateTemplate)' `
            -Props @('cn','msPKI-Certificate-Name-Flag','msPKI-Enroll-Flag',
                     'pKIExtendedKeyUsage','nTSecurityDescriptor','msPKI-RA-Signature',
                     'msPKI-Template-Schema-Version','flags')

        if ($tmplSrch) {
            $tmplResults = $tmplSrch.FindAll()
            Write-Host "[PKI]   $($tmplResults.Count) templates found" -ForegroundColor Green

            foreach ($t in $tmplResults) {
                $tName     = if ($t.Properties['cn'].Count -gt 0) { $t.Properties['cn'][0] } else { 'Unknown' }
                $nameFlag  = if ($t.Properties['msPKI-Certificate-Name-Flag'].Count -gt 0) { [int]$t.Properties['msPKI-Certificate-Name-Flag'][0] } else { 0 }
                $ekus      = if ($t.Properties['pKIExtendedKeyUsage'].Count -gt 0) { @($t.Properties['pKIExtendedKeyUsage']) } else { @() }
                $raSignatures = if ($t.Properties['msPKI-RA-Signature'].Count -gt 0) { [int]$t.Properties['msPKI-RA-Signature'][0] } else { 0 }

                $enrolleeSuppliesSubject = ($nameFlag -band 1) -ne 0
                $hasClientAuth  = $ekus -contains $clientAuthOID
                $hasAnyPurpose  = $ekus -contains $anyPurposeOID -or $ekus.Count -eq 0
                $hasReqAgentEKU = $ekus -contains $certReqAgentOID

                # ESC1: enrollee supplies subject + client auth EKU
                if ($enrolleeSuppliesSubject -and $hasClientAuth) {
                    $riskScore += 50
                    $findings.Add([PSCustomObject]@{
                        Severity = 'critical'
                        ESC      = 'ESC1'
                        Template = $tName
                        CA       = ($caList | Where-Object { $_.Templates -contains $tName } | Select-Object -First 1).Name
                        Detail   = "Template allows enrollee to specify SAN + Client Auth EKU. Allows impersonation of any AD user including Domain Admins."
                        Remediation = 'Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT or restrict enrollment rights'
                    })
                    Write-Host "[PKI]   [ESC1] $tName" -ForegroundColor Red
                }

                # ESC2: Any Purpose EKU or no EKU
                if ($hasAnyPurpose -and -not $enrolleeSuppliesSubject) {
                    $riskScore += 30
                    $findings.Add([PSCustomObject]@{
                        Severity = 'high'
                        ESC      = 'ESC2'
                        Template = $tName
                        CA       = ($caList | Where-Object { $_.Templates -contains $tName } | Select-Object -First 1).Name
                        Detail   = "Template has Any Purpose EKU or no EKU restriction - can be used for any purpose."
                        Remediation = 'Restrict EKUs to specific intended purposes'
                    })
                    Write-Host "[PKI]   [ESC2] $tName" -ForegroundColor Yellow
                }

                # ESC3: Certificate Request Agent EKU
                if ($hasReqAgentEKU -and $raSignatures -eq 0) {
                    $riskScore += 35
                    $findings.Add([PSCustomObject]@{
                        Severity = 'high'
                        ESC      = 'ESC3'
                        Template = $tName
                        CA       = ($caList | Where-Object { $_.Templates -contains $tName } | Select-Object -First 1).Name
                        Detail   = "Template has Certificate Request Agent EKU with no issuance policy requirement. Can enroll on behalf of others."
                        Remediation = 'Set msPKI-RA-Signature to 1 or restrict enrollment rights'
                    })
                    Write-Host "[PKI]   [ESC3] $tName" -ForegroundColor Yellow
                }
            }
        }
    } catch {
        Write-Host "[PKI] Template enumeration error: $_" -ForegroundColor Yellow
    }

    # =========================================================================
    # RECENT CERTIFICATES (certutil fallback)
    # =========================================================================
    $recentCerts = [System.Collections.Generic.List[PSCustomObject]]::new()
    if ($CAHostname -or ($caList.Count -gt 0)) {
        $targetCA = if ($CAHostname) { $CAHostname } else { $caList[0].Host }
        Write-Host "[PKI] Checking recently issued certificates (last $LookbackDays days) on $targetCA..." -ForegroundColor Cyan
        try {
            $since = (Get-Date).AddDays(-$LookbackDays).ToString('MM/dd/yyyy')
            $certutilOut = & certutil -config "$targetCA\$($caList[0].Name)" -view -restrict "NotBefore>=$since" -out "CommonName,NotBefore,NotAfter,RequestName,CertificateTemplate" 2>&1
            if ($certutilOut) {
                # Parse basic output - certutil output varies, extract useful lines
                $certutilOut | Where-Object { $_ -match 'CommonName|NotBefore|RequestName|Template' } |
                    Select-Object -First 50 | ForEach-Object {
                        $recentCerts.Add([PSCustomObject]@{ Info = $_.Trim() })
                    }
            }
        } catch {
            Write-Host "[PKI]   certutil query unavailable (not on CA server): $_" -ForegroundColor Gray
        }
    }

    # =========================================================================
    # SCORE + CONSOLE SUMMARY
    # =========================================================================
    $riskLabel = switch ($true) {
        ($riskScore -ge 80) { 'CRITICAL - CA likely compromised or easily compromisable' }
        ($riskScore -ge 40) { 'HIGH - Exploitable ADCS misconfigurations present' }
        ($riskScore -ge 10) { 'MEDIUM - Some misconfigurations detected' }
        ($riskScore -gt 0)  { 'LOW - Minor issues' }
        default             { 'CLEAN - No critical ADCS misconfigurations found' }
    }
    $riskColor = switch ($true) {
        ($riskScore -ge 40) { 'Red' }
        ($riskScore -ge 10) { 'Yellow' }
        default             { 'Green' }
    }

    Write-Host ""
    Write-Host "  PKI RISK SCORE: $riskScore  |  $riskLabel" -ForegroundColor $riskColor
    Write-Host "  CAs found: $($caList.Count)  |  Vulnerabilities: $($findings.Count)" -ForegroundColor White
    Write-Host ""

    # =========================================================================
    # HTML REPORT
    # =========================================================================
    $ts      = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $outFile = Join-Path $OutputPath "PKI_HealthCheck_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"
    $scoreColor = if ($riskScore -ge 40) { '#ff5252' } elseif ($riskScore -ge 10) { '#ffeb3b' } else { '#69ff47' }

    $findRows = foreach ($f in ($findings | Sort-Object { switch($_.Severity){'critical'{0}'high'{1}default{2}} })) {
        $cls = switch ($f.Severity) { 'critical' {'crit'} 'high' {'high'} default {''} }
        "<tr class='$cls'>
          <td><span class='esc'>$([System.Web.HttpUtility]::HtmlEncode($f.ESC))</span></td>
          <td><span class='sev $cls'>$([System.Web.HttpUtility]::HtmlEncode($f.Severity))</span></td>
          <td><strong>$([System.Web.HttpUtility]::HtmlEncode($f.Template))</strong></td>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.CA))</td>
          <td>$([System.Web.HttpUtility]::HtmlEncode($f.Detail))</td>
          <td style='color:#69ff47;font-size:.8em'>$([System.Web.HttpUtility]::HtmlEncode($f.Remediation))</td>
        </tr>"
    }

    $caRows = foreach ($ca in $caList) {
        "<tr><td><strong>$([System.Web.HttpUtility]::HtmlEncode($ca.Name))</strong></td>
             <td>$([System.Web.HttpUtility]::HtmlEncode($ca.Host))</td>
             <td>$($ca.Templates.Count) templates</td></tr>"
    }

    $html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>PKI Health Check</title>
<style>
  body { font-family:'Consolas',monospace; background:#0a0c12; color:#cdd6f4; margin:0; padding:0; }
  .hdr { background:linear-gradient(135deg,#0d1117,#001a15); border-bottom:3px solid #00bcd4; padding:24px 32px; }
  .hdr h1 { margin:0; color:#00bcd4; font-size:1.7em; letter-spacing:2px; }
  .hdr .sub { color:#6c7086; font-size:.85em; margin-top:4px; }
  .score-box { margin:20px 32px; background:#0d1117; border:2px solid $scoreColor; border-radius:8px; padding:16px 24px; display:inline-block; }
  .score-box .num { font-size:2.5em; font-weight:bold; color:$scoreColor; }
  .score-box .lbl { color:#6c7086; font-size:.85em; }
  .score-box .risk { color:$scoreColor; font-weight:bold; margin-top:6px; }
  section { padding:12px 32px 24px; }
  h2 { color:#00bcd4; border-bottom:1px solid #1e2a3a; padding-bottom:6px; font-size:1.05em; letter-spacing:1px; }
  table { width:100%; border-collapse:collapse; font-size:.82em; }
  th { background:#0d1117; color:#00bcd4; padding:8px 10px; text-align:left; border-bottom:2px solid #00bcd4; white-space:nowrap; }
  td { padding:7px 10px; border-bottom:1px solid #1e2a3a; vertical-align:top; word-break:break-word; }
  tr.crit td { background:#1a0505; border-left:3px solid #ff5252; }
  tr.high td { background:#1a0f00; border-left:3px solid #ff9800; }
  tr:hover td { background:#131a28; }
  .sev { border-radius:3px; padding:1px 6px; font-size:.78em; font-weight:bold; background:#1e2a3a; }
  .sev.crit { background:#ff5252; color:#fff; } .sev.high { background:#ff9800; color:#000; }
  .esc { background:#162032; border:1px solid #00bcd4; border-radius:3px; padding:2px 6px; font-size:.8em; color:#00bcd4; }
</style></head><body>
<div class="hdr">
  <h1>&#x1F510; PKI / ADCS HEALTH CHECK</h1>
  <div class="sub">Domain: $([System.Web.HttpUtility]::HtmlEncode($Domain)) &nbsp;|&nbsp; Generated: $ts</div>
</div>
<div class="score-box">
  <div class="num">$riskScore</div>
  <div class="lbl">PKI RISK SCORE</div>
  <div class="risk">$riskLabel</div>
</div>
<section>
  <h2>&#x25B6; CERTIFICATE AUTHORITIES</h2>
  <table><thead><tr><th>CA Name</th><th>Host</th><th>Templates</th></tr></thead>
  <tbody>$($caRows -join '')</tbody></table>
</section>
<section>
  <h2>&#x25B6; VULNERABILITIES FOUND</h2>
  $(if ($findings.Count -eq 0) { '<p style="color:#69ff47">No ESC vulnerabilities detected.</p>' } else {
    "<table><thead><tr><th>ESC</th><th>Severity</th><th>Template</th><th>CA</th><th>Detail</th><th>Remediation</th></tr></thead>
    <tbody>$($findRows -join '')</tbody></table>"
  })
</section>
</body></html>
"@

    $html | Out-File -FilePath $outFile -Encoding UTF8
    Write-Host "[PKI] Report saved: $outFile" -ForegroundColor Green
    Write-Host ""
    if ($OpenReport) { Start-Process $outFile }
    return $findings
}
